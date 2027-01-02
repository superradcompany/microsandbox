//! Transactional supervisor catalog intake and read projections.

use microsandbox_db::{DbReadConnection, DbWriteConnection, pool::DbPools};
use microsandbox_protocol::{
    supervisor::{
        CatalogEvent, CreateSandboxIntent, DesiredSandboxState, DurableMutation, ForkSandboxIntent,
        ForkSandboxResult, InputRequirement, LocalControlMode, Mutation, ObservedSandboxState,
        OperationAccepted, OperationAction, OperationId, OperationLifecycle, OperationRecord,
        RequestDisposition, RequestDispositionKind, RestoreSnapshotIntent,
        RevisionCompactedDetails, RuntimeBootId, RuntimeEndpoints, SandboxActionIntent,
        SandboxLineageId, SandboxList, SandboxLocator, SandboxRecord, StartSandboxIntent,
        StopSupervisorIntent, StopSupervisorResult, SupervisorObligations, SupervisorRequestId,
        SupervisorStatus, VersionedDocument, WatchCatalog,
    },
    wire,
};
use rand::Rng;
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, Statement};
use sha2::{Digest as _, Sha256};

use crate::isolation::IsolationSupport;
use crate::{
    SupervisorServiceError, SupervisorServiceResult, new_operation_id, new_supervisor_instance_id,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Bound the durable watch backlog independently from live connection and queued-byte limits.
const MAX_RETAINED_CATALOG_EVENTS: usize = if cfg!(test) { 32 } else { 4_096 };
const MAX_RETAINED_CATALOG_BYTES: usize = if cfg!(test) {
    64 * 1024
} else {
    16 * 1024 * 1024
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Durable mutation acceptance and whether it came from replay storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedMutation {
    /// Public operation acceptance record.
    pub operation: OperationAccepted,
    /// Whether the same request identity and fingerprint were already recorded.
    pub replayed: bool,
}

/// One bounded retained-event scan, including filtered revisions consumed by the scan.
pub struct RetainedCatalogBatch {
    /// Matching public events in revision order.
    pub events: Vec<CatalogEvent>,
    /// Highest retained revision examined, even when filters omitted its event.
    pub scanned_through: u64,
}

/// One durably claimed operation and its prepared external-effect identity.
#[derive(Clone)]
pub struct ClaimedOperation {
    /// Operation being reconciled.
    pub operation_id: OperationId,
    /// Stable request family used to decode the canonical intent.
    pub kind: String,
    /// Target lineage serialized into the effect fence.
    pub sandbox_lineage_id: SandboxLineageId,
    /// Human-readable target name resolved at claim time.
    pub sandbox_name: String,
    /// Runtime boot observed before the effect was issued, when one was active.
    pub target_runtime_boot_id: Option<RuntimeBootId>,
    /// Exact canonical request payload accepted by the supervisor.
    pub canonical_intent: Vec<u8>,
    /// Prepared effect-ledger identity.
    pub effect_id: Vec<u8>,
    /// Durable non-secret requirements that must be borrowed before effect issue.
    pub input_requirements: Vec<InputRequirement>,
}

/// One durably claimed cleanup for an exact supervised sandbox identity.
pub struct ClaimedCleanup {
    /// Durable cleanup-ledger identity.
    pub cleanup_id: Vec<u8>,
    /// Exact lineage that owned the sandbox when cleanup was enqueued.
    pub sandbox_lineage_id: SandboxLineageId,
    /// Exact database row identity, absent only when an older runtime already removed it.
    pub sandbox_id: Option<i32>,
    /// Human-readable name retained for diagnostics after row disappearance.
    pub sandbox_name: String,
}

/// One exact active runtime whose ownership lock should be inspected by the supervisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitoredRuntime {
    /// Durable supervisor run projection that names this exact boot.
    pub supervisor_run_id: i64,
    /// Existing database run row for the exact runtime process.
    pub run_id: i32,
    /// Host-recorded PID. A free lifecycle lock alone never proves this process exited.
    pub pid: Option<i32>,
    /// Existing sandbox row associated with the run.
    pub sandbox_id: i32,
    /// Durable lineage that owns the runtime.
    pub sandbox_lineage_id: SandboxLineageId,
    /// Human-readable name used to acquire the process-ownership locks.
    pub sandbox_name: String,
}

/// Durable disposition of one cleanup attempt.
#[derive(Clone, Copy)]
pub enum CleanupResolution {
    /// The target row is proven absent and its supervised lineage can be released.
    Completed,
    /// The target no longer belongs to this obligation; retain the sandbox and stop retrying.
    Canceled,
    /// A transient condition prevented cleanup; make the obligation claimable again.
    Retry,
}

/// Runtime identity proven immediately after one successful external effect.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObservedRuntime {
    /// Existing database run row.
    pub run_id: i32,
    /// Runtime-generated boot identity.
    pub runtime_boot_id: RuntimeBootId,
    /// Last successful framed-control mutation revision.
    pub runtime_revision: u64,
    /// Runtime-owned lifecycle name.
    pub lifecycle: String,
    /// Host PID verified against both the database and transport peer.
    pub pid: i32,
    /// Canonical direct data-plane endpoint.
    pub agent_endpoint: String,
}

/// Verified child runtime attached to one forked child lineage.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObservedChildRuntime {
    /// Stable lineage identity of the forked child.
    pub sandbox_lineage_id: SandboxLineageId,
    /// Verified runtime state observed for the child.
    pub runtime: ObservedRuntime,
}

/// Successful effect result plus optional proof of the runtime left active by it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExecutedEffect {
    /// Portable public operation result.
    pub result: VersionedDocument,
    /// Verified runtime state, when an active runtime exists after the effect.
    pub runtime: Option<ObservedRuntime>,
    /// Verified child runtimes left active by a multi-sandbox effect such as `sandbox.fork`.
    #[serde(default)]
    pub child_runtimes: Vec<ObservedChildRuntime>,
}

/// Transactional access to the supervisor-owned records in `msb.db`.
pub struct SupervisorStore {
    read: DbReadConnection,
    write: DbWriteConnection,
    instance_id: microsandbox_protocol::supervisor::SupervisorInstanceId,
    cursor_key: [u8; 32],
    isolation: IsolationSupport,
}

struct ResolvedSandbox {
    jail_limits: microsandbox_protocol::supervisor::JailLimitRequest,
    lineage_id: SandboxLineageId,
    sandbox_name: String,
    intent_revision: u64,
    isolation_profile: String,
}

#[derive(Clone)]
struct ReplacementTarget {
    lineage_id: SandboxLineageId,
    sandbox_id: Option<i32>,
}

/// A catalog-selected log source, not authority derived from a reusable sandbox name.
pub(crate) struct LogOwner {
    pub run_record: i64,
    pub sandbox_id: i32,
    pub name: String,
    pub lineage: Vec<u8>,
    pub boot: [u8; 16],
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SupervisorStore {
    /// Page through exact current-lineage boots, including stopped boots awaiting collection.
    pub(crate) async fn log_owners(&self, after: i64) -> SupervisorServiceResult<Vec<LogOwner>> {
        let rows = self.read.query_all_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT sr.id, s.id AS sandbox_id, c.sandbox_name, c.sandbox_lineage_id, sr.runtime_boot_id FROM sandbox_local_control c JOIN sandbox s ON s.id = c.sandbox_id AND s.name = c.sandbox_name JOIN supervisor_run sr ON sr.sandbox_lineage_id = c.sandbox_lineage_id WHERE c.preferred_control_mode = 'supervised' AND sr.id > ? ORDER BY sr.id LIMIT 256",
            [after.into()],
        )).await?;
        rows.into_iter()
            .map(|row| {
                let bytes: Vec<u8> = row.try_get("", "runtime_boot_id")?;
                let boot: [u8; 16] = bytes.try_into().map_err(|_| {
                    SupervisorServiceError::Backend("invalid runtime log boot identity".into())
                })?;
                Ok(LogOwner {
                    run_record: row.try_get("", "id")?,
                    sandbox_id: row.try_get("", "sandbox_id")?,
                    name: row.try_get("", "sandbox_name")?,
                    lineage: row.try_get("", "sandbox_lineage_id")?,
                    boot,
                })
            })
            .collect()
    }

    /// Call again under the name-transition guard before opening the output directory. A
    /// historical boot may remain after deletion; it must never write into a replacement name.
    pub(crate) async fn log_owner_is_current(
        &self,
        owner: &LogOwner,
    ) -> SupervisorServiceResult<bool> {
        Ok(self.read.query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT 1 FROM sandbox_local_control c JOIN sandbox s ON s.id = c.sandbox_id AND s.name = c.sandbox_name JOIN supervisor_run sr ON sr.sandbox_lineage_id = c.sandbox_lineage_id WHERE s.id = ? AND s.name = ? AND c.sandbox_lineage_id = ? AND c.preferred_control_mode = 'supervised' AND sr.id = ? AND sr.runtime_boot_id = ?",
            vec![owner.sandbox_id.into(), owner.name.clone().into(), owner.lineage.clone().into(), owner.run_record.into(), owner.boot.to_vec().into()],
        )).await?.is_some())
    }

    /// Wrap migrated catalog pools for one supervisor process.
    pub fn from_pools(pools: &DbPools) -> Self {
        let mut cursor_key = [0; 32];
        rand::rng().fill_bytes(&mut cursor_key);
        Self {
            read: pools.read().clone(),
            write: pools.write().clone(),
            instance_id: new_supervisor_instance_id(),
            cursor_key,
            isolation: IsolationSupport::default(),
        }
    }

    /// Construct only from an opaque proof produced by the same backend's enforcing route.
    /// Ordinary callers and in-memory tests remain none-only through `from_pools`.
    #[doc(hidden)]
    pub fn from_pools_with_jailer_readiness(
        pools: &DbPools,
        readiness: microsandbox::runtime::SupervisorJailerReadiness,
    ) -> Self {
        Self {
            isolation: IsolationSupport::from_readiness(readiness),
            ..Self::from_pools(pools)
        }
    }

    pub(crate) fn validate_isolation(&self, profile: &str) -> SupervisorServiceResult<()> {
        self.isolation.validate(profile)
    }

    pub(crate) fn validate_jail_request(
        &self,
        profile: &str,
        request: microsandbox_protocol::supervisor::JailLimitRequest,
    ) -> SupervisorServiceResult<()> {
        self.isolation.validate_request(profile, request)
    }

    pub(crate) fn isolation_profiles(&self) -> Vec<String> {
        self.isolation.profiles()
    }

    pub(crate) fn managed_tls_ca_feature(&self) -> Option<&'static str> {
        self.isolation.managed_tls_ca_feature()
    }

    pub(crate) fn with_isolation(mut self, isolation: IsolationSupport) -> Self {
        self.isolation = isolation;
        self
    }

    pub(crate) async fn wait_for_jail_probe(&self) {
        self.isolation.wait_for_probe().await;
    }

    /// Return the process identity used by handshakes and status projections.
    pub fn instance_id(&self) -> microsandbox_protocol::supervisor::SupervisorInstanceId {
        self.instance_id
    }

    /// Return a bounded supervisor health projection.
    pub async fn status(
        &self,
        launch_profile: microsandbox_protocol::supervisor::LaunchProfile,
    ) -> SupervisorServiceResult<SupervisorStatus> {
        self.reconcile_terminated_runs().await?;
        let revision = self.catalog_revision().await?;
        let sandbox_count = scalar_u64(
            &self.read,
            "SELECT COUNT(*) AS value FROM sandbox_local_control",
        )
        .await?;
        let running_count = scalar_u64(
            &self.read,
            "SELECT COUNT(*) AS value FROM sandbox_local_control WHERE preferred_control_mode = 'supervised' AND observed_lifecycle IN ('creating', 'starting', 'running', 'paused', 'stopping')",
        )
        .await?;
        let non_terminal_operations = scalar_u64(
            &self.read,
            "SELECT COUNT(*) AS value FROM supervisor_operation WHERE lifecycle NOT IN ('succeeded', 'failed', 'canceled', 'superseded') AND NOT (lifecycle = 'blocked' AND phase = 'waiting_for_transient_input')",
        )
        .await?;
        let cleanup_obligations = scalar_u64(
            &self.read,
            "SELECT COUNT(*) AS value FROM supervisor_cleanup_obligation WHERE terminal_result IS NULL",
        )
        .await?;
        let authority_recovery = scalar_u64(
            &self.read,
            "SELECT COUNT(*) AS value FROM supervisor_effect WHERE state IN ('prepared', 'issued')",
        )
        .await?;
        let obligations = SupervisorObligations {
            active_runtimes: running_count,
            non_terminal_operations,
            restart_obligations: 0,
            leases: 0,
            cleanup_obligations,
            authority_recovery,
        };
        let shutdown_eligible = obligations == SupervisorObligations::default();
        Ok(SupervisorStatus {
            supervisor_instance_id: self.instance_id,
            launch_profile,
            catalog_revision: revision,
            oldest_catalog_revision: self.oldest_catalog_revision().await?,
            sandbox_count,
            running_count,
            obligations,
            reconciled: true,
            draining: false,
            shutdown_eligible,
        })
    }

    /// Durably deduplicate an ordinary zero-obligation supervisor shutdown request.
    ///
    /// The shutdown itself remains process-local, but retaining the typed acceptance lets a
    /// caller recover a response lost while the accepting instance was entering draining state.
    pub async fn replayed_supervisor_stop(
        &self,
        request: &StopSupervisorIntent,
        exact_payload: &[u8],
    ) -> SupervisorServiceResult<Option<StopSupervisorResult>> {
        const KIND: &str = "supervisor.stop";
        const RESULT_SCHEMA_GENERATION: u32 = 1;

        let fingerprint = request_fingerprint(KIND, exact_payload);
        let Some(row) = self
            .read
            .query_one_raw(statement(
                "SELECT request_fingerprint, operation_id, response_disposition, response_body_or_error FROM supervisor_request_replay WHERE supervisor_request_id = ?",
                vec![request.supervisor_request_id.0.to_vec().into()],
            ))
            .await?
        else {
            return Ok(None);
        };
        let recorded: Vec<u8> = row.try_get("", "request_fingerprint")?;
        if recorded != fingerprint {
            return Err(SupervisorServiceError::Conflict(
                "supervisor_request_id was already used for a different intent".into(),
            ));
        }
        let body: Vec<u8> = row.try_get("", "response_body_or_error")?;
        if row.try_get::<String>("", "response_disposition")? == "rejected" {
            return Err(SupervisorServiceError::RetainedRejection(decode_stored(
                &body,
                "request rejection",
            )?));
        }
        if row
            .try_get::<Option<Vec<u8>>>("", "operation_id")?
            .is_some()
        {
            return Err(SupervisorServiceError::InvalidRequest(
                "stored supervisor stop replay unexpectedly names an operation".into(),
            ));
        }
        let document: VersionedDocument = decode_stored(&body, "supervisor stop replay document")?;
        if document.schema_generation != RESULT_SCHEMA_GENERATION {
            return Err(SupervisorServiceError::InvalidRequest(
                "stored supervisor stop result has an unsupported schema".into(),
            ));
        }
        Ok(Some(decode_stored(
            &document.cbor,
            "supervisor stop replay result",
        )?))
    }

    /// Persist a new shutdown acceptance or return its exact retained replay.
    pub async fn accept_supervisor_stop(
        &self,
        request: &StopSupervisorIntent,
        exact_payload: &[u8],
        result: &StopSupervisorResult,
    ) -> SupervisorServiceResult<StopSupervisorResult> {
        const KIND: &str = "supervisor.stop";
        const RESULT_SCHEMA_GENERATION: u32 = 1;

        let fingerprint = request_fingerprint(KIND, exact_payload);
        let result_document = VersionedDocument {
            schema_generation: RESULT_SCHEMA_GENERATION,
            cbor: wire::encode(result).map_err(|_| {
                SupervisorServiceError::InvalidRequest(
                    "supervisor stop result could not be encoded".into(),
                )
            })?,
        };
        let encoded_document = wire::encode(&result_document).map_err(|_| {
            SupervisorServiceError::InvalidRequest(
                "supervisor stop replay document could not be encoded".into(),
            )
        })?;
        let proposed = *result;
        self.write
            .transaction(|transaction| {
                let fingerprint = fingerprint.clone();
                let encoded_document = encoded_document.clone();
                async move {
                    if let Some(row) = transaction
                        .query_one_raw(statement(
                            "SELECT request_fingerprint, operation_id, response_disposition, response_body_or_error FROM supervisor_request_replay WHERE supervisor_request_id = ?",
                            vec![request.supervisor_request_id.0.to_vec().into()],
                        ))
                        .await?
                    {
                        let recorded: Vec<u8> = row.try_get("", "request_fingerprint")?;
                        if recorded != fingerprint {
                            return Err(SupervisorServiceError::Conflict(
                                "supervisor_request_id was already used for a different intent"
                                    .into(),
                            ));
                        }
                        let body: Vec<u8> = row.try_get("", "response_body_or_error")?;
                        if row.try_get::<String>("", "response_disposition")? == "rejected" {
                            return Err(SupervisorServiceError::RetainedRejection(decode_stored(
                                &body,
                                "request rejection",
                            )?));
                        }
                        if row.try_get::<Option<Vec<u8>>>("", "operation_id")?.is_some() {
                            return Err(SupervisorServiceError::InvalidRequest(
                                "stored supervisor stop replay unexpectedly names an operation"
                                    .into(),
                            ));
                        }
                        let document: VersionedDocument =
                            decode_stored(&body, "supervisor stop replay document")?;
                        if document.schema_generation != RESULT_SCHEMA_GENERATION {
                            return Err(SupervisorServiceError::InvalidRequest(
                                "stored supervisor stop result has an unsupported schema".into(),
                            ));
                        }
                        let retained = decode_stored(
                            &document.cbor,
                            "supervisor stop replay result",
                        )?;
                        return Ok((transaction, retained));
                    }

                    let revision = next_catalog_revision(&transaction).await?;
                    transaction.execute_raw(statement(
                        "INSERT INTO supervisor_request_replay (supervisor_request_id, request_fingerprint, request_kind, response_disposition, response_body_or_error, catalog_revision) VALUES (?, ?, ?, 'accepted', ?, ?)",
                        vec![request.supervisor_request_id.0.to_vec().into(), fingerprint.into(), KIND.into(), encoded_document.clone().into(), revision.into()],
                    )).await?;
                    transaction.execute_raw(statement(
                        "INSERT INTO supervisor_catalog_event (catalog_revision, event_kind, body) VALUES (?, 'supervisor.stop.accepted', ?)",
                        vec![revision.into(), encoded_document.into()],
                    )).await?;
                    prune_catalog_events(&transaction).await?;
                    Ok((transaction, proposed))
                }
            })
            .await
    }

    /// Durably reserve a new supervised lineage and accept its create operation.
    pub async fn accept_create(
        &self,
        durable: &DurableMutation<CreateSandboxIntent>,
    ) -> SupervisorServiceResult<AcceptedMutation> {
        self.isolation.validate_request(
            &durable.mutation.intent.isolation_profile,
            durable.mutation.intent.create_options.jail_limits,
        )?;
        if !supported_construction_schema(durable.mutation.intent.spec.schema_generation)
            || !durable.validate()
            || !validate_create_input_requirements(
                &durable.input_requirements,
                &durable.mutation.intent.spec,
                false,
            )
        {
            return Err(SupervisorServiceError::InvalidRequest(
                "create mutation or transient input requirements are invalid".into(),
            ));
        }
        let mutation = &durable.mutation;
        if mutation.intent.name.is_empty() {
            return Err(SupervisorServiceError::InvalidRequest(
                "sandbox name must not be empty".into(),
            ));
        }
        let durable_payload = wire::encode(durable).map_err(|_| {
            SupervisorServiceError::InvalidRequest(
                "durable create intent could not be encoded".into(),
            )
        })?;
        let canonical_intent = wire::encode(mutation).map_err(|_| {
            SupervisorServiceError::InvalidRequest("create intent could not be encoded".into())
        })?;
        let fingerprint = request_fingerprint("sandbox.create", &durable_payload);
        if let Some(proof) = self.isolation.disk_proof(
            &mutation.intent.isolation_profile,
            mutation.intent.create_options.jail_limits,
        )? {
            // Replay does not depend on the continued existence of an old restore archive
            // or bind source. The writer repeats deduplication before reserving anything.
            if let Some(previous) =
                replayed_acceptance(&self.read, mutation.supervisor_request_id, &fingerprint)
                    .await?
            {
                return Ok(previous);
            }
            check_disk_document(&proof, &mutation.intent.spec, &mutation.intent.name, false)
                .await?;
        }
        let request_id = mutation.supervisor_request_id;
        let intent = mutation.intent.clone();
        let expected_revision = mutation.expected_catalog_revision;
        let requirements = durable.input_requirements.clone();
        self.write
            .transaction(|transaction| {
                let fingerprint = fingerprint.clone();
                let intent = intent.clone();
                let canonical_intent = canonical_intent.clone();
                let requirements = requirements.clone();
                async move {
                    if let Some(replayed) =
                        replayed_acceptance(&transaction, request_id, &fingerprint).await?
                    {
                        return Ok((transaction, replayed));
                    }
                    assert_catalog_revision(&transaction, expected_revision).await?;
                    let replacement = prepare_create_admission(
                        &transaction,
                        intent.sandbox_lineage_id,
                        &intent.name,
                        intent.create_options.replace_existing,
                    )
                    .await?;
                    let revision = next_catalog_revision(&transaction).await?;
                    let observed = if requirements.is_empty() { "creating" } else { "absent" };
                    if replacement.is_none() {
                        transaction.execute_raw(statement(
                            "INSERT INTO sandbox_local_control (sandbox_lineage_id, sandbox_name, preferred_control_mode, desired_lifecycle, observed_lifecycle, intent_revision, desired_config_generation, isolation_profile, jail_limits_requested) VALUES (?, ?, 'supervised', 'running', ?, 1, 1, ?, ?)",
                            vec![intent.sandbox_lineage_id.0.to_vec().into(), intent.name.clone().into(), observed.into(), intent.isolation_profile.clone().into(), encode_jail_request(&intent.create_options.jail_limits)?.into()],
                        )).await?;
                    }
                    let accepted = accepted_operation(
                        request_id,
                        intent.sandbox_lineage_id,
                        1,
                        revision,
                        !requirements.is_empty(),
                    );
                    persist_acceptance(
                        &transaction,
                        "sandbox.create",
                        &canonical_intent,
                        &fingerprint,
                        &accepted,
                        &intent.name,
                        &requirements,
                    )
                    .await?;
                    if let Some(replaced) = replacement {
                        persist_replacement(
                            &transaction,
                            accepted.operation_id,
                            &replaced,
                            &intent.isolation_profile,
                            &intent.create_options.jail_limits,
                        )
                        .await?;
                    }
                    Ok((
                        transaction,
                        AcceptedMutation {
                            operation: accepted,
                            replayed: false,
                        },
                    ))
                }
            })
            .await
    }

    /// Durably reserve a restored supervised lineage and accept its restore operation.
    pub async fn accept_restore(
        &self,
        durable: &DurableMutation<RestoreSnapshotIntent>,
    ) -> SupervisorServiceResult<AcceptedMutation> {
        self.isolation.validate_request(
            &durable.mutation.intent.isolation_profile,
            durable.mutation.intent.create_options.jail_limits,
        )?;
        if !supported_construction_schema(durable.mutation.intent.options.schema_generation)
            || !durable.validate()
            || !validate_create_input_requirements(
                &durable.input_requirements,
                &durable.mutation.intent.options,
                true,
            )
        {
            return Err(SupervisorServiceError::InvalidRequest(
                "restore mutation or transient input requirements are invalid".into(),
            ));
        }
        let mutation = &durable.mutation;
        if mutation.intent.name.is_empty() {
            return Err(SupervisorServiceError::InvalidRequest(
                "sandbox name must not be empty".into(),
            ));
        }
        let durable_payload = wire::encode(durable).map_err(|_| {
            SupervisorServiceError::InvalidRequest(
                "durable restore intent could not be encoded".into(),
            )
        })?;
        let canonical_intent = wire::encode(mutation).map_err(|_| {
            SupervisorServiceError::InvalidRequest("restore intent could not be encoded".into())
        })?;
        let fingerprint = request_fingerprint("snapshot.restore", &durable_payload);
        if let Some(proof) = self.isolation.disk_proof(
            &mutation.intent.isolation_profile,
            mutation.intent.create_options.jail_limits,
        )? {
            // Replay does not depend on the continued existence of an old restore archive
            // or bind source. The writer repeats deduplication before reserving anything.
            if let Some(previous) =
                replayed_acceptance(&self.read, mutation.supervisor_request_id, &fingerprint)
                    .await?
            {
                return Ok(previous);
            }
            check_disk_document(
                &proof,
                &mutation.intent.options,
                &mutation.intent.name,
                true,
            )
            .await?;
        }
        let request_id = mutation.supervisor_request_id;
        let intent = mutation.intent.clone();
        let expected_revision = mutation.expected_catalog_revision;
        let requirements = durable.input_requirements.clone();
        self.write
            .transaction(|transaction| {
                let fingerprint = fingerprint.clone();
                let intent = intent.clone();
                let canonical_intent = canonical_intent.clone();
                let requirements = requirements.clone();
                async move {
                    if let Some(replayed) =
                        replayed_acceptance(&transaction, request_id, &fingerprint).await?
                    {
                        return Ok((transaction, replayed));
                    }
                    assert_catalog_revision(&transaction, expected_revision).await?;
                    let replacement = prepare_create_admission(
                        &transaction,
                        intent.sandbox_lineage_id,
                        &intent.name,
                        intent.create_options.replace_existing,
                    )
                    .await?;
                    let revision = next_catalog_revision(&transaction).await?;
                    let observed = if requirements.is_empty() { "creating" } else { "absent" };
                    if replacement.is_none() {
                        transaction.execute_raw(statement(
                            "INSERT INTO sandbox_local_control (sandbox_lineage_id, sandbox_name, preferred_control_mode, desired_lifecycle, observed_lifecycle, intent_revision, desired_config_generation, isolation_profile, jail_limits_requested) VALUES (?, ?, 'supervised', 'running', ?, 1, 1, ?, ?)",
                            vec![intent.sandbox_lineage_id.0.to_vec().into(), intent.name.clone().into(), observed.into(), intent.isolation_profile.clone().into(), encode_jail_request(&intent.create_options.jail_limits)?.into()],
                        )).await?;
                    }
                    let accepted = accepted_operation(
                        request_id,
                        intent.sandbox_lineage_id,
                        1,
                        revision,
                        !requirements.is_empty(),
                    );
                    persist_acceptance(
                        &transaction,
                        "snapshot.restore",
                        &canonical_intent,
                        &fingerprint,
                        &accepted,
                        &intent.name,
                        &requirements,
                    )
                    .await?;
                    if let Some(replaced) = replacement {
                        persist_replacement(
                            &transaction,
                            accepted.operation_id,
                            &replaced,
                            &intent.isolation_profile,
                            &intent.create_options.jail_limits,
                        )
                        .await?;
                    }
                    Ok((
                        transaction,
                        AcceptedMutation {
                            operation: accepted,
                            replayed: false,
                        },
                    ))
                }
            })
            .await
    }

    /// Atomically reserve every fork child before accepting source-side capture work.
    pub async fn accept_fork(
        &self,
        mutation: &Mutation<ForkSandboxIntent>,
        exact_payload: &[u8],
    ) -> SupervisorServiceResult<AcceptedMutation> {
        if !mutation.validate() {
            return Err(SupervisorServiceError::InvalidRequest(
                "supervisor_request_id must be a UUIDv7".into(),
            ));
        }
        if mutation.intent.children.is_empty()
            || mutation.intent.children.iter().any(|child| {
                child.name.is_empty()
                    || child.patch.as_ref().is_some_and(|patch| {
                        !supported_construction_schema(patch.schema_generation)
                    })
            })
        {
            return Err(SupervisorServiceError::InvalidRequest(
                "fork requires valid child specs and at least one non-empty child name".into(),
            ));
        }
        let fingerprint = request_fingerprint("sandbox.fork", exact_payload);
        let request_id = mutation.supervisor_request_id;
        let intent = mutation.intent.clone();
        let expected_revision = mutation.expected_catalog_revision;
        self.write
            .transaction(|transaction| {
                let fingerprint = fingerprint.clone();
                let intent = intent.clone();
                async move {
                    if let Some(replayed) =
                        replayed_acceptance(&transaction, request_id, &fingerprint).await?
                    {
                        return Ok((transaction, replayed));
                    }
                    assert_catalog_revision(&transaction, expected_revision).await?;
                    let source = resolve_sandbox(&transaction, &intent.sandbox).await?;
                    // Children inherit the source policy; reject before reserving any child.
                    self.isolation.validate_request(&source.isolation_profile, source.jail_limits)?;
                    if let Some(proof) = self.isolation.disk_proof(&source.isolation_profile, source.jail_limits)? {
                        check_disk_record(&proof, &transaction, &source.sandbox_name).await?;
                        for child in &intent.children {
                            let spec = child.patch.as_ref().ok_or_else(|| SupervisorServiceError::InvalidJailLimits("cannot verify missing fork storage layout".into()))?;
                            check_disk_document(&proof, spec, &child.name, false).await?;
                        }
                    }
                    for child in &intent.children {
                        assert_lineage_available(
                            &transaction,
                            child.sandbox_lineage_id,
                            &child.name,
                        )
                        .await?;
                    }
                    let mut lineages = std::collections::HashSet::new();
                    let mut names = std::collections::HashSet::new();
                    if intent.children.iter().any(|child| {
                        !lineages.insert(child.sandbox_lineage_id)
                            || !names.insert(child.name.as_str())
                    }) {
                        return Err(SupervisorServiceError::Conflict(
                            "fork child names and lineages must be unique".into(),
                        ));
                    }
                    let revision = next_catalog_revision(&transaction).await?;
                    let intent_revision = source.intent_revision + 1;
                    transaction.execute_raw(statement(
                        "UPDATE sandbox_local_control SET intent_revision = ?, updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id = ?",
                        vec![intent_revision.into(), source.lineage_id.0.to_vec().into()],
                    )).await?;
                    for child in &intent.children {
                        transaction.execute_raw(statement(
                            "INSERT INTO sandbox_local_control (sandbox_lineage_id, sandbox_name, preferred_control_mode, desired_lifecycle, observed_lifecycle, intent_revision, desired_config_generation, isolation_profile, jail_limits_requested) VALUES (?, ?, 'supervised', 'running', 'creating', 1, 1, ?, ?)",
                            vec![child.sandbox_lineage_id.0.to_vec().into(), child.name.clone().into(), source.isolation_profile.clone().into(), encode_jail_request(&source.jail_limits)?.into()],
                        )).await?;
                    }
                    let accepted = accepted_operation(
                        request_id,
                        source.lineage_id,
                        intent_revision,
                        revision,
                        false,
                    );
                    persist_acceptance(
                        &transaction,
                        "sandbox.fork",
                        exact_payload,
                        &fingerprint,
                        &accepted,
                        &source.sandbox_name,
                        &[],
                    )
                    .await?;
                    Ok((
                        transaction,
                        AcceptedMutation {
                            operation: accepted,
                            replayed: false,
                        },
                    ))
                }
            })
            .await
    }

    /// Durably accept a lifecycle action and update the lineage's desired state.
    pub async fn accept_action(
        &self,
        kind: &'static str,
        mutation: &Mutation<SandboxActionIntent>,
        exact_payload: &[u8],
    ) -> SupervisorServiceResult<AcceptedMutation> {
        if !mutation.validate() {
            return Err(SupervisorServiceError::InvalidRequest(
                "supervisor_request_id must be a UUIDv7".into(),
            ));
        }
        let desired = match kind {
            "sandbox.start" | "sandbox.restart" => "running",
            "sandbox.stop" | "sandbox.drain" | "sandbox.kill" => "stopped",
            "sandbox.remove" => "absent",
            _ => {
                return Err(SupervisorServiceError::InvalidRequest(format!(
                    "unsupported lifecycle action {kind}"
                )));
            }
        };
        let observed = match kind {
            "sandbox.start" => "starting",
            "sandbox.stop" | "sandbox.drain" | "sandbox.kill" | "sandbox.restart" => "stopping",
            "sandbox.remove" => "removing",
            _ => unreachable!("validated lifecycle action"),
        };
        let fingerprint = request_fingerprint(kind, exact_payload);
        let request_id = mutation.supervisor_request_id;
        let locator = mutation.intent.sandbox.clone();
        let expected_revision = mutation.expected_catalog_revision;
        self.write
            .transaction(|transaction| {
                let fingerprint = fingerprint.clone();
                let locator = locator.clone();
                async move {
                    if let Some(replayed) =
                        replayed_acceptance(&transaction, request_id, &fingerprint).await?
                    {
                        return Ok((transaction, replayed));
                    }
                    assert_catalog_revision(&transaction, expected_revision).await?;
                    let target = resolve_sandbox(&transaction, &locator).await?;
                    if matches!(kind, "sandbox.start" | "sandbox.restart") {
                        self.validate_jail_request(&target.isolation_profile, target.jail_limits)?;
                        if let Some(proof) = self.isolation.disk_proof(&target.isolation_profile, target.jail_limits)? {
                            check_disk_record(&proof, &transaction, &target.sandbox_name).await?;
                        }
                    }
                    let revision = next_catalog_revision(&transaction).await?;
                    let intent_revision = target.intent_revision + 1;
                    let updated = transaction
                        .execute_raw(statement(
                            "UPDATE sandbox_local_control SET desired_lifecycle = ?, observed_lifecycle = ?, intent_revision = ?, updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id = ? AND preferred_control_mode = 'supervised'",
                            vec![desired.into(), observed.into(), intent_revision.into(), target.lineage_id.0.to_vec().into()],
                        ))
                        .await?;
                    if updated.rows_affected() != 1 {
                        return Err(SupervisorServiceError::Conflict(
                            "sandbox lifecycle ownership changed before admission".into(),
                        ));
                    }
                    let accepted = accepted_operation(
                        request_id,
                        target.lineage_id,
                        intent_revision,
                        revision,
                        false,
                    );
                    persist_acceptance(
                        &transaction,
                        kind,
                        exact_payload,
                        &fingerprint,
                        &accepted,
                        &target.sandbox_name,
                        &[],
                    )
                    .await?;
                    Ok((
                        transaction,
                        AcceptedMutation {
                            operation: accepted,
                            replayed: false,
                        },
                    ))
                }
            })
            .await
    }

    /// Durably accept start, including an explicit terminal-state ownership transition.
    pub async fn accept_start(
        &self,
        mutation: &Mutation<StartSandboxIntent>,
        exact_payload: &[u8],
    ) -> SupervisorServiceResult<AcceptedMutation> {
        if !mutation.validate() {
            return Err(SupervisorServiceError::InvalidRequest(
                "supervisor_request_id must be a UUIDv7".into(),
            ));
        }
        if let Some(profile) = &mutation.intent.isolation_profile {
            self.validate_isolation(profile)?;
        }
        let fingerprint = request_fingerprint("sandbox.start", exact_payload);
        let request_id = mutation.supervisor_request_id;
        let intent = mutation.intent.clone();
        let expected_revision = mutation.expected_catalog_revision;
        self.write
            .transaction(|transaction| {
                let fingerprint = fingerprint.clone();
                let intent = intent.clone();
                async move {
                    if let Some(replayed) =
                        replayed_acceptance(&transaction, request_id, &fingerprint).await?
                    {
                        return Ok((transaction, replayed));
                    }
                    assert_catalog_revision(&transaction, expected_revision).await?;
                    let query = match &intent.sandbox {
                        SandboxLocator::Lineage { lineage_id } => statement(
                            "SELECT sandbox_lineage_id, sandbox_name, intent_revision, preferred_control_mode, observed_lifecycle, isolation_profile, jail_limits_requested FROM sandbox_local_control WHERE sandbox_lineage_id = ?",
                            vec![lineage_id.0.to_vec().into()],
                        ),
                        SandboxLocator::Name { name } => statement(
                            "SELECT sandbox_lineage_id, sandbox_name, intent_revision, preferred_control_mode, observed_lifecycle, isolation_profile, jail_limits_requested FROM sandbox_local_control WHERE sandbox_name = ?",
                            vec![name.clone().into()],
                        ),
                    };
                    let row = transaction
                        .query_one_raw(query)
                        .await?
                        .ok_or(SupervisorServiceError::SandboxNotFound)?;
                    let observed: String = row.try_get("", "observed_lifecycle")?;
                    if !matches!(observed.as_str(), "stopped" | "failed") {
                        return Err(SupervisorServiceError::Conflict(
                            "sandbox ownership and isolation may change only while terminal".into(),
                        ));
                    }
                    let lineage_id = fixed_16(row.try_get("", "sandbox_lineage_id")?)?;
                    let sandbox_name: String = row.try_get("", "sandbox_name")?;
                    let intent_revision = row.try_get::<i64>("", "intent_revision")? as u64 + 1;
                    let existing_control_mode: String = row.try_get("", "preferred_control_mode")?;
                    let requested_control_mode = match intent.control_mode {
                        Some(mode) => match mode {
                            LocalControlMode::Direct => "direct",
                            LocalControlMode::Supervised => "supervised",
                        }
                        .to_owned(),
                        None => existing_control_mode.clone(),
                    };
                    if existing_control_mode == "direct" && requested_control_mode == "direct" {
                        return Err(SupervisorServiceError::Conflict(
                            "a direct-owned sandbox must be started through the direct backend"
                                .into(),
                        ));
                    }
                    // A supervised-to-direct start is a durable ownership handoff, not an
                    // external launch effect. Keep the existing supervisor fence in place until
                    // completion commits the direct/stopped state atomically.
                    let direct_handoff = existing_control_mode == "supervised"
                        && requested_control_mode == "direct";
                    let recorded_profile: String = row.try_get("", "isolation_profile")?;
                    if recorded_profile != crate::isolation::NONE && intent.isolation_profile.as_ref().is_some_and(|next| next != &recorded_profile) {
                        return Err(SupervisorServiceError::Conflict("isolation is pinned to this lineage; create a new sandbox to change it".into()));
                    }
                    // Direct launch cannot enforce the host jail. A simultaneous request to
                    // clear the profile must not turn this ownership transfer into a downgrade.
                    if requested_control_mode == "direct" && (recorded_profile != "none"
                        || intent.isolation_profile.as_deref().is_some_and(|profile| profile != "none")) {
                        self.validate_isolation(&recorded_profile)?;
                        return Err(SupervisorServiceError::Conflict(
                            "direct mode cannot enforce the sandbox isolation profile".into(),
                        ));
                    }
                    let control_mode = if direct_handoff {
                        existing_control_mode
                    } else {
                        requested_control_mode
                    };
                    let desired_lifecycle = if direct_handoff { "stopped" } else { "running" };
                    let observed_lifecycle = if direct_handoff { "stopped" } else { "starting" };
                    let isolation_profile = intent
                        .isolation_profile
                        .unwrap_or(recorded_profile);
                    // Omission preserves the recorded policy, never an implicit downgrade.
                    // This also prevents an unsupported policy escaping via direct handoff.
                    let limits = decode_optional(row.try_get("", "jail_limits_requested")?, "requested jail limits")?.unwrap_or_default();
                    self.validate_jail_request(&isolation_profile, limits)?;
                    if let Some(proof) = self.isolation.disk_proof(&isolation_profile, limits)? {
                        check_disk_record(&proof, &transaction, &row.try_get::<String>("", "sandbox_name")?).await?;
                    }
                    let revision = next_catalog_revision(&transaction).await?;
                    let updated = transaction.execute_raw(statement(
                        "UPDATE sandbox_local_control SET preferred_control_mode = ?, isolation_profile = ?, desired_lifecycle = ?, observed_lifecycle = ?, intent_revision = ?, updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id = ? AND observed_lifecycle IN ('stopped', 'failed')",
                        vec![control_mode.into(), isolation_profile.into(), desired_lifecycle.into(), observed_lifecycle.into(), intent_revision.into(), lineage_id.0.to_vec().into()],
                    )).await?;
                    if updated.rows_affected() != 1 {
                        return Err(SupervisorServiceError::Conflict(
                            "sandbox ceased to be terminal before start admission".into(),
                        ));
                    }
                    let accepted = accepted_operation(
                        request_id,
                        lineage_id,
                        intent_revision,
                        revision,
                        false,
                    );
                    persist_acceptance(
                        &transaction,
                        "sandbox.start",
                        exact_payload,
                        &fingerprint,
                        &accepted,
                        &sandbox_name,
                        &[],
                    )
                    .await?;
                    Ok((
                        transaction,
                        AcceptedMutation {
                            operation: accepted,
                            replayed: false,
                        },
                    ))
                }
            })
            .await
    }

    /// Durably accept a supervised mutation that preserves desired lifecycle.
    pub async fn accept_scoped_mutation(
        &self,
        kind: &'static str,
        request_id: SupervisorRequestId,
        expected_revision: Option<u64>,
        locator: &SandboxLocator,
        exact_payload: &[u8],
    ) -> SupervisorServiceResult<AcceptedMutation> {
        if kind == "sandbox.modify" {
            return Err(SupervisorServiceError::InvalidRequest(
                "modify requires typed transient-input admission".into(),
            ));
        }
        self.accept_scoped_with_inputs(
            kind,
            request_id,
            expected_revision,
            locator,
            exact_payload,
            exact_payload,
            &[],
        )
        .await
    }

    /// Validate and normalize the inner document before SQLite sees any application bytes.
    /// The replay fingerprint covers the durable declaration, never a transient delivery.
    pub(crate) async fn accept_modify(
        &self,
        durable: &DurableMutation<microsandbox_protocol::supervisor::ModifySandboxIntent>,
    ) -> SupervisorServiceResult<AcceptedMutation> {
        let invalid = || {
            SupervisorServiceError::InvalidRequest(
                "invalid secret slots or modification patch".into(),
            )
        };
        let mut mutation = durable.mutation.clone();
        if !durable.validate() || mutation.intent.patch.schema_generation != 1 {
            return Err(invalid());
        }
        let patch: microsandbox_types::SandboxModificationPatch =
            wire::decode_record(&mutation.intent.patch.cbor).map_err(|_| invalid())?;
        if patch.secrets.iter().any(|s| !s.value.is_empty()) {
            return Err(invalid());
        }
        for requirement in &durable.input_requirements {
            let InputRequirement::InlineSecret { slot_id } = requirement else {
                return Err(invalid());
            };
            let Some(secret) = patch.secrets.get((slot_id.0 - 1) as usize) else {
                return Err(invalid());
            };
            let valid_source = match &secret.source {
                None => true,
                Some(microsandbox_types::SecretSource::Env { var }) => !var.is_empty(),
                Some(microsandbox_types::SecretSource::Store { .. }) => false,
            };
            if secret.name.is_empty() || !valid_source {
                return Err(invalid());
            }
        }
        // Discard unknown inner fields, including any sender-provided opaque bytes.
        mutation.intent.patch.cbor = wire::encode(&patch).map_err(|_| invalid())?;
        self.accept_scoped_with_inputs(
            "sandbox.modify",
            mutation.supervisor_request_id,
            mutation.expected_catalog_revision,
            &mutation.intent.sandbox,
            &wire::encode(&mutation).map_err(|_| invalid())?,
            &wire::encode(durable).map_err(|_| invalid())?,
            &durable.input_requirements,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn accept_scoped_with_inputs(
        &self,
        kind: &'static str,
        request_id: SupervisorRequestId,
        expected_revision: Option<u64>,
        locator: &SandboxLocator,
        exact_payload: &[u8],
        fingerprint_payload: &[u8],
        requirements: &[InputRequirement],
    ) -> SupervisorServiceResult<AcceptedMutation> {
        if !request_id.is_uuid_v7() {
            return Err(SupervisorServiceError::InvalidRequest(
                "supervisor_request_id must be a UUIDv7".into(),
            ));
        }
        let fingerprint = request_fingerprint(kind, fingerprint_payload);
        let locator = locator.clone();
        self.write
            .transaction(|transaction| {
                let fingerprint = fingerprint.clone();
                let locator = locator.clone();
                async move {
                    if let Some(replayed) =
                        replayed_acceptance(&transaction, request_id, &fingerprint).await?
                    {
                        return Ok((transaction, replayed));
                    }
                    assert_catalog_revision(&transaction, expected_revision).await?;
                    let target = resolve_sandbox(&transaction, &locator).await?;
                    let revision = next_catalog_revision(&transaction).await?;
                    let intent_revision = target.intent_revision + 1;
                    transaction
                        .execute_raw(statement(
                            "UPDATE sandbox_local_control SET intent_revision = ?, updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id = ? AND preferred_control_mode = 'supervised'",
                            vec![intent_revision.into(), target.lineage_id.0.to_vec().into()],
                        ))
                        .await?;
                    let accepted = accepted_operation(
                        request_id,
                        target.lineage_id,
                        intent_revision,
                        revision,
                        !requirements.is_empty(),
                    );
                    persist_acceptance(
                        &transaction,
                        kind,
                        exact_payload,
                        &fingerprint,
                        &accepted,
                        &target.sandbox_name,
                        requirements,
                    )
                    .await?;
                    Ok((
                        transaction,
                        AcceptedMutation {
                            operation: accepted,
                            replayed: false,
                        },
                    ))
                }
            })
            .await
    }

    /// Inspect one sandbox by lineage or name.
    pub async fn inspect(
        &self,
        locator: &SandboxLocator,
    ) -> SupervisorServiceResult<SandboxRecord> {
        let statement = match locator {
            SandboxLocator::Lineage { lineage_id } => statement(
                "SELECT c.sandbox_lineage_id, c.sandbox_name, c.preferred_control_mode, c.desired_lifecycle, c.observed_lifecycle, c.intent_revision, c.desired_config_generation, c.isolation_profile, c.jail_limits_requested, (SELECT r.jail_limits_applied FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS jail_limits_applied, (SELECT r.runtime_boot_id FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS runtime_boot_id, (SELECT r.agent_endpoint FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS agent_endpoint, (SELECT o.operation_id FROM supervisor_operation o WHERE o.sandbox_name = c.sandbox_name AND o.lifecycle IN ('pending', 'running', 'blocked', 'recovering') ORDER BY o.created_at, o.rowid LIMIT 1) AS active_operation_id, (SELECT COALESCE(o.blocker, o.terminal_result_or_error) FROM supervisor_operation o WHERE o.sandbox_name = c.sandbox_name AND (o.blocker IS NOT NULL OR (o.lifecycle = 'failed' AND o.terminal_result_or_error IS NOT NULL)) ORDER BY o.updated_at DESC, o.rowid DESC LIMIT 1) AS recovery_error FROM sandbox_local_control c WHERE c.sandbox_lineage_id = ?",
                vec![lineage_id.0.to_vec().into()],
            ),
            SandboxLocator::Name { name } => statement(
                "SELECT c.sandbox_lineage_id, c.sandbox_name, c.preferred_control_mode, c.desired_lifecycle, c.observed_lifecycle, c.intent_revision, c.desired_config_generation, c.isolation_profile, c.jail_limits_requested, (SELECT r.jail_limits_applied FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS jail_limits_applied, (SELECT r.runtime_boot_id FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS runtime_boot_id, (SELECT r.agent_endpoint FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS agent_endpoint, (SELECT o.operation_id FROM supervisor_operation o WHERE o.sandbox_name = c.sandbox_name AND o.lifecycle IN ('pending', 'running', 'blocked', 'recovering') ORDER BY o.created_at, o.rowid LIMIT 1) AS active_operation_id, (SELECT COALESCE(o.blocker, o.terminal_result_or_error) FROM supervisor_operation o WHERE o.sandbox_name = c.sandbox_name AND (o.blocker IS NOT NULL OR (o.lifecycle = 'failed' AND o.terminal_result_or_error IS NOT NULL)) ORDER BY o.updated_at DESC, o.rowid DESC LIMIT 1) AS recovery_error FROM sandbox_local_control c WHERE c.sandbox_name = ?",
                vec![name.clone().into()],
            ),
        };
        let row = self
            .read
            .query_one_raw(statement)
            .await?
            .ok_or(SupervisorServiceError::SandboxNotFound)?;
        sandbox_record(&row, self.catalog_revision().await?)
    }

    /// List one integrity-protected page of sandbox projections.
    pub async fn list_sandboxes(
        &self,
        limit: u32,
        cursor: &[u8],
    ) -> SupervisorServiceResult<SandboxList> {
        if limit == 0 {
            return Err(SupervisorServiceError::InvalidRequest(
                "sandbox list limit must be greater than zero".into(),
            ));
        }
        let limit = limit.min(100);
        let current_revision = self.catalog_revision().await?;
        let after_rowid = if cursor.is_empty() {
            0
        } else {
            let (revision, rowid) = self.decode_cursor(cursor)?;
            if revision != current_revision {
                return Err(SupervisorServiceError::Conflict(
                    "sandbox list cursor belongs to an older catalog revision".into(),
                ));
            }
            rowid
        };
        let rows = self
            .read
            .query_all_raw(statement(
                "SELECT c.rowid AS cursor_rowid, c.sandbox_lineage_id, c.sandbox_name, c.preferred_control_mode, c.desired_lifecycle, c.observed_lifecycle, c.intent_revision, c.desired_config_generation, c.isolation_profile, c.jail_limits_requested, (SELECT r.jail_limits_applied FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS jail_limits_applied, (SELECT r.runtime_boot_id FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS runtime_boot_id, (SELECT r.agent_endpoint FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS agent_endpoint, (SELECT o.operation_id FROM supervisor_operation o WHERE o.sandbox_name = c.sandbox_name AND o.lifecycle IN ('pending', 'running', 'blocked', 'recovering') ORDER BY o.created_at, o.rowid LIMIT 1) AS active_operation_id, (SELECT COALESCE(o.blocker, o.terminal_result_or_error) FROM supervisor_operation o WHERE o.sandbox_name = c.sandbox_name AND (o.blocker IS NOT NULL OR (o.lifecycle = 'failed' AND o.terminal_result_or_error IS NOT NULL)) ORDER BY o.updated_at DESC, o.rowid DESC LIMIT 1) AS recovery_error FROM sandbox_local_control c WHERE c.rowid > ? ORDER BY c.rowid LIMIT ?",
                vec![after_rowid.into(), (i64::from(limit) + 1).into()],
            ))
            .await?;
        let has_more = rows.len() > limit as usize;
        let rows = &rows[..rows.len().min(limit as usize)];
        let sandboxes = rows
            .iter()
            .map(|row| sandbox_record(row, current_revision))
            .collect::<SupervisorServiceResult<Vec<_>>>()?;
        let next_cursor = if has_more {
            let rowid = rows
                .last()
                .expect("a page with another row has at least one returned row")
                .try_get::<i64>("", "cursor_rowid")?;
            self.encode_cursor(current_revision, rowid)
        } else {
            Vec::new()
        };
        Ok(SandboxList {
            catalog_revision: current_revision,
            sandboxes,
            next_cursor,
        })
    }

    /// Look up the safe retained disposition of one semantic request.
    pub async fn request_disposition(
        &self,
        request_id: SupervisorRequestId,
    ) -> SupervisorServiceResult<RequestDisposition> {
        let row = self
            .read
            .query_one_raw(statement(
                "SELECT request_kind, operation_id, response_disposition, response_body_or_error, catalog_revision FROM supervisor_request_replay WHERE supervisor_request_id = ?",
                vec![request_id.0.to_vec().into()],
            ))
            .await?
            .ok_or(SupervisorServiceError::RequestNotFound)?;
        let disposition = match row.try_get::<String>("", "response_disposition")?.as_str() {
            "accepted" => RequestDispositionKind::Accepted,
            "rejected" => RequestDispositionKind::Rejected,
            _ => {
                return Err(SupervisorServiceError::InvalidRequest(
                    "stored request disposition is invalid".into(),
                ));
            }
        };
        let operation_id = row
            .try_get::<Option<Vec<u8>>>("", "operation_id")?
            .map(fixed_operation_id)
            .transpose()?;
        let body: Vec<u8> = row.try_get("", "response_body_or_error")?;
        let error = (disposition == RequestDispositionKind::Rejected)
            .then(|| decode_stored(&body, "request rejection"))
            .transpose()?;
        let response = (disposition == RequestDispositionKind::Accepted && operation_id.is_none())
            .then(|| decode_stored(&body, "accepted administrative response"))
            .transpose()?;
        Ok(RequestDisposition {
            supervisor_request_id: request_id,
            request_kind: row.try_get("", "request_kind")?,
            disposition,
            operation_id,
            recorded_catalog_revision: row.try_get::<i64>("", "catalog_revision")? as u64,
            current_catalog_revision: self.catalog_revision().await?,
            response,
            error,
            retained_until_unix_ms: None,
        })
    }

    /// Retain an exact semantic rejection so a lost response cannot turn the same request identity
    /// into a later acceptance after catalog state changes.
    pub async fn record_rejection(
        &self,
        kind: &str,
        request_id: SupervisorRequestId,
        exact_payload: &[u8],
        error: &microsandbox_protocol::supervisor::SupervisorError,
    ) -> SupervisorServiceResult<microsandbox_protocol::supervisor::SupervisorError> {
        let fingerprint = request_fingerprint(kind, exact_payload);
        let encoded_error = wire::encode(error).map_err(|_| {
            SupervisorServiceError::InvalidRequest("request rejection could not be encoded".into())
        })?;
        self.write
            .transaction(|transaction| {
                let fingerprint = fingerprint.clone();
                let encoded_error = encoded_error.clone();
                async move {
                    if let Some(row) = transaction
                        .query_one_raw(statement(
                            "SELECT request_fingerprint, response_disposition, response_body_or_error FROM supervisor_request_replay WHERE supervisor_request_id = ?",
                            vec![request_id.0.to_vec().into()],
                        ))
                        .await?
                    {
                        let recorded: Vec<u8> = row.try_get("", "request_fingerprint")?;
                        if recorded != fingerprint {
                            return Err(SupervisorServiceError::Conflict(
                                "supervisor_request_id was already used for a different intent".into(),
                            ));
                        }
                        if row.try_get::<String>("", "response_disposition")? == "rejected" {
                            let body: Vec<u8> = row.try_get("", "response_body_or_error")?;
                            let retained = decode_stored(&body, "request rejection")?;
                            return Ok((transaction, retained));
                        }
                        return Err(SupervisorServiceError::Conflict(
                            "supervisor_request_id was already accepted".into(),
                        ));
                    }
                    let revision = current_catalog_revision(&transaction).await?;
                    transaction.execute_raw(statement(
                        "INSERT INTO supervisor_request_replay (supervisor_request_id, request_fingerprint, request_kind, response_disposition, response_body_or_error, catalog_revision) VALUES (?, ?, ?, 'rejected', ?, ?)",
                        vec![request_id.0.to_vec().into(), fingerprint.into(), kind.into(), encoded_error.into(), revision.into()],
                    )).await?;
                    Ok((transaction, error.clone()))
                }
            })
            .await
    }

    /// Look up one durable asynchronous operation.
    pub async fn operation(
        &self,
        operation_id: OperationId,
    ) -> SupervisorServiceResult<OperationRecord> {
        let row = self
            .read
            .query_one_raw(statement(
                "SELECT operation_id, origin_supervisor_request_id, kind, sandbox_lineage_id, intent_revision, lifecycle, phase, progress_revision, structured_progress, blocker, terminal_result_or_error FROM supervisor_operation WHERE operation_id = ?",
                vec![operation_id.0.to_vec().into()],
            ))
            .await?
            .ok_or(SupervisorServiceError::OperationNotFound)?;
        operation_record(&row, self.catalog_revision().await?)
    }

    /// Load the exact non-secret requirements for an eligible input attachment.
    pub async fn input_requirements_for_attachment(
        &self,
        operation_id: OperationId,
        origin_request_id: SupervisorRequestId,
    ) -> SupervisorServiceResult<Vec<InputRequirement>> {
        let operation = self
            .read
            .query_one_raw(statement(
                "SELECT lifecycle, phase, origin_supervisor_request_id FROM supervisor_operation WHERE operation_id = ?",
                vec![operation_id.0.to_vec().into()],
            ))
            .await?
            .ok_or(SupervisorServiceError::OperationNotFound)?;
        let stored_request: Vec<u8> = operation.try_get("", "origin_supervisor_request_id")?;
        if stored_request != origin_request_id.0 {
            return Err(SupervisorServiceError::Conflict(
                "operation and originating supervisor request do not match".into(),
            ));
        }
        if operation.try_get::<String>("", "lifecycle")? != "blocked"
            || operation.try_get::<String>("", "phase")? != "waiting_for_transient_input"
        {
            return Err(SupervisorServiceError::Conflict(
                "operation is not eligible for transient input attachment".into(),
            ));
        }
        self.input_requirements(operation_id).await
    }

    /// Make a blocked operation scheduler-eligible after its required leases are attached.
    pub async fn activate_after_input_attachment(
        &self,
        operation_id: OperationId,
    ) -> SupervisorServiceResult<OperationRecord> {
        self.write
            .transaction(|transaction| async move {
                let updated = transaction.execute_raw(statement(
                    "UPDATE supervisor_operation SET lifecycle = 'pending', phase = 'inputs_available', progress_revision = progress_revision + 1, blocker = NULL, updated_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND lifecycle = 'blocked' AND phase = 'waiting_for_transient_input' AND EXISTS (SELECT 1 FROM supervisor_input_requirement r WHERE r.operation_id = supervisor_operation.operation_id AND r.materialization_state = 'required')",
                    vec![operation_id.0.to_vec().into()],
                )).await?;
                if updated.rows_affected() != 1 {
                    return Err(SupervisorServiceError::Conflict(
                        "operation input eligibility changed before activation".into(),
                    ));
                }
                transaction.execute_raw(statement(
                    "UPDATE sandbox_local_control SET observed_lifecycle = 'creating', updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id = (SELECT sandbox_lineage_id FROM supervisor_operation WHERE operation_id = ?)",
                    vec![operation_id.0.to_vec().into()],
                )).await?;
                let revision = next_catalog_revision(&transaction).await?;
                let row = query_operation(&transaction, operation_id)
                    .await?
                    .ok_or(SupervisorServiceError::OperationNotFound)?;
                let record = operation_record(&row, revision)?;
                let lineage_id = record.sandbox_lineage_id.ok_or_else(|| {
                    SupervisorServiceError::InvalidRequest(
                        "input operation is missing its sandbox lineage".into(),
                    )
                })?;
                transaction.execute_raw(statement(
                    "INSERT INTO supervisor_catalog_event (catalog_revision, event_kind, sandbox_lineage_id, operation_id, body) VALUES (?, 'operation.inputs_available', ?, ?, ?)",
                    vec![revision.into(), lineage_id.0.to_vec().into(), operation_id.0.to_vec().into(), wire::encode(&record).map_err(|_| SupervisorServiceError::InvalidRequest("input event could not be encoded".into()))?.into()],
                )).await?;
                prune_catalog_events(&transaction).await?;
                Ok((transaction, record))
            })
            .await
    }

    /// Return a claimed operation to its input blocker before an effect was issued.
    pub async fn reblock_missing_inputs(
        &self,
        claimed: &ClaimedOperation,
    ) -> SupervisorServiceResult<()> {
        let operation_id = claimed.operation_id;
        let effect_id = claimed.effect_id.clone();
        self.write
            .transaction(|transaction| {
                let effect_id = effect_id.clone();
                async move {
                transaction.execute_raw(statement(
                    "UPDATE supervisor_effect SET state = 'failed', terminal_error = X'' WHERE effect_id = ? AND state = 'prepared'",
                    vec![effect_id.into()],
                )).await?;
                transaction.execute_raw(statement(
                    "UPDATE supervisor_operation_attempt SET lifecycle = 'failed', completed_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND lifecycle = 'running'",
                    vec![operation_id.0.to_vec().into()],
                )).await?;
                transaction.execute_raw(statement(
                    "UPDATE supervisor_operation SET lifecycle = 'blocked', phase = 'waiting_for_transient_input', progress_revision = progress_revision + 1, updated_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND lifecycle = 'running'",
                    vec![operation_id.0.to_vec().into()],
                )).await?;
                transaction.execute_raw(statement(
                    "UPDATE sandbox_local_control SET observed_lifecycle = 'absent', updated_at = CURRENT_TIMESTAMP WHERE sandbox_id IS NULL AND sandbox_lineage_id = (SELECT sandbox_lineage_id FROM supervisor_operation WHERE operation_id = ? AND kind IN ('sandbox.create', 'snapshot.restore'))",
                    vec![operation_id.0.to_vec().into()],
                )).await?;
                let _ = next_catalog_revision(&transaction).await?;
                Ok((transaction, ()))
                }
            })
            .await
    }

    /// Demote lease-dependent pending work after process restart before publishing readiness.
    pub async fn recover_missing_transient_inputs(&self) -> SupervisorServiceResult<u64> {
        self.write
            .transaction(|transaction| async move {
                let updated = transaction.execute_unprepared(
                    "UPDATE supervisor_operation SET lifecycle = 'blocked', phase = 'waiting_for_transient_input', progress_revision = progress_revision + 1, updated_at = CURRENT_TIMESTAMP WHERE lifecycle = 'pending' AND EXISTS (SELECT 1 FROM supervisor_input_requirement r WHERE r.operation_id = supervisor_operation.operation_id AND r.materialization_state = 'required')",
                ).await?;
                if updated.rows_affected() > 0 {
                    transaction.execute_unprepared(
                        "UPDATE sandbox_local_control SET observed_lifecycle = 'absent', updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id IN (SELECT sandbox_lineage_id FROM supervisor_operation WHERE lifecycle = 'blocked' AND phase = 'waiting_for_transient_input' AND kind IN ('sandbox.create', 'snapshot.restore')) AND sandbox_id IS NULL",
                    ).await?;
                    let _ = next_catalog_revision(&transaction).await?;
                }
                Ok((transaction, updated.rows_affected()))
            })
            .await
    }

    /// Read all still-required input constraints for reconciliation.
    pub async fn input_requirements(
        &self,
        operation_id: OperationId,
    ) -> SupervisorServiceResult<Vec<InputRequirement>> {
        let rows = self.read.query_all_raw(statement(
            "SELECT non_secret_constraints FROM supervisor_input_requirement WHERE operation_id = ? AND materialization_state = 'required' ORDER BY input_slot_id",
            vec![operation_id.0.to_vec().into()],
        )).await?;
        rows.into_iter()
            .map(|row| {
                let bytes: Vec<u8> = row.try_get("", "non_secret_constraints")?;
                decode_stored(&bytes, "transient input requirement")
            })
            .collect()
    }

    /// Durably cancel or retry an operation at an operation-specific safe boundary.
    pub async fn act_on_operation(
        &self,
        kind: &'static str,
        mutation: &Mutation<microsandbox_protocol::supervisor::OperationSelector>,
        exact_payload: &[u8],
    ) -> SupervisorServiceResult<OperationRecord> {
        if !mutation.validate() {
            return Err(SupervisorServiceError::InvalidRequest(
                "supervisor_request_id must be a UUIDv7".into(),
            ));
        }
        if !matches!(kind, "operation.cancel" | "operation.retry") {
            return Err(SupervisorServiceError::InvalidRequest(
                "unsupported operation action".into(),
            ));
        }
        let fingerprint = request_fingerprint(kind, exact_payload);
        let request_id = mutation.supervisor_request_id;
        let operation_id = mutation.intent.operation_id;
        let expected_revision = mutation.expected_catalog_revision;
        self.write
            .transaction(|transaction| {
                let fingerprint = fingerprint.clone();
                async move {
                    if let Some(row) = transaction
                        .query_one_raw(statement(
                            "SELECT request_fingerprint, response_body_or_error FROM supervisor_request_replay WHERE supervisor_request_id = ?",
                            vec![request_id.0.to_vec().into()],
                        ))
                        .await?
                    {
                        let recorded: Vec<u8> = row.try_get("", "request_fingerprint")?;
                        if recorded != fingerprint {
                            return Err(SupervisorServiceError::Conflict(
                                "supervisor_request_id was already used for a different intent"
                                    .into(),
                            ));
                        }
                        let response: Vec<u8> = row.try_get("", "response_body_or_error")?;
                        return Ok((
                            transaction,
                            decode_stored(&response, "operation action response")?,
                        ));
                    }
                    assert_catalog_revision(&transaction, expected_revision).await?;
                    let row = query_operation(&transaction, operation_id)
                        .await?
                        .ok_or(SupervisorServiceError::OperationNotFound)?;
                    let operation_kind: String = row.try_get("", "kind")?;
                    let current = operation_record(&row, current_catalog_revision(&transaction).await?)?;
                    match (kind, current.lifecycle) {
                        (
                            "operation.cancel",
                            OperationLifecycle::Pending | OperationLifecycle::Blocked,
                        ) if matches!(operation_kind.as_str(), "sandbox.create" | "snapshot.restore") => {
                            // Create and restore reserve a name before issue. Canceling their
                            // pre-issue operation must release that reservation, or an apparently
                            // canceled request would leave a phantom sandbox forever. Replacement
                            // admission retains the old control row, so only its staging record is
                            // rolled back.
                            let replacement = transaction.query_one_raw(statement(
                                "SELECT 1 AS present FROM supervisor_replacement WHERE operation_id = ? AND state = 'staged'",
                                vec![operation_id.0.to_vec().into()],
                            )).await?.is_some();
                            if replacement {
                                transaction.execute_raw(statement(
                                    "UPDATE supervisor_replacement SET state = 'rolled_back', resolved_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND state = 'staged'",
                                    vec![operation_id.0.to_vec().into()],
                                )).await?;
                            } else if let Some(lineage_id) = current.sandbox_lineage_id {
                                transaction.execute_raw(statement(
                                    "DELETE FROM sandbox_local_control WHERE sandbox_lineage_id = ? AND sandbox_id IS NULL",
                                    vec![lineage_id.0.to_vec().into()],
                                )).await?;
                            }
                            transaction.execute_raw(statement(
                                "UPDATE supervisor_operation SET lifecycle = 'canceled', phase = 'canceled', progress_revision = progress_revision + 1, terminal_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE operation_id = ?",
                                vec![operation_id.0.to_vec().into()],
                            )).await?;
                        }
                        (
                            "operation.cancel",
                            OperationLifecycle::Succeeded
                            | OperationLifecycle::Failed
                            | OperationLifecycle::Canceled
                            | OperationLifecycle::Superseded,
                        ) => {}
                        ("operation.cancel", _) => {
                            return Err(SupervisorServiceError::Conflict(
                                "operation has crossed its safe cancellation boundary".into(),
                            ));
                        }
                        // Failed is terminal. In particular, an uncertain issued effect must never
                        // become a fresh effect merely because a client asked to retry it. Future
                        // retryable blockers can opt in from a pre-issue `blocked` phase with an
                        // operation-specific guard; transient inputs use `operation.provide_inputs`.
                        ("operation.retry", _) => {
                            return Err(SupervisorServiceError::Conflict(
                                "operation is not at a safe explicit-retry boundary".into(),
                            ));
                        }
                        _ => unreachable!("validated operation action"),
                    }
                    let revision = next_catalog_revision(&transaction).await?;
                    let row = query_operation(&transaction, operation_id)
                        .await?
                        .ok_or(SupervisorServiceError::OperationNotFound)?;
                    let response = operation_record(&row, revision)?;
                    let response_bytes = wire::encode(&response).map_err(|_| {
                        SupervisorServiceError::InvalidRequest(
                            "operation action response could not be encoded".into(),
                        )
                    })?;
                    transaction.execute_raw(statement(
                        "INSERT INTO supervisor_request_replay (supervisor_request_id, request_fingerprint, request_kind, operation_id, response_disposition, response_body_or_error, catalog_revision) VALUES (?, ?, ?, ?, 'accepted', ?, ?)",
                        vec![request_id.0.to_vec().into(), fingerprint.into(), kind.into(), operation_id.0.to_vec().into(), response_bytes.clone().into(), revision.into()],
                    )).await?;
                    transaction.execute_raw(statement(
                        "INSERT INTO supervisor_catalog_event (catalog_revision, event_kind, sandbox_lineage_id, operation_id, body) VALUES (?, ?, ?, ?, ?)",
                        vec![revision.into(), format!("{kind}.accepted").into(), response.sandbox_lineage_id.map(|value| value.0.to_vec()).into(), operation_id.0.to_vec().into(), response_bytes.into()],
                    )).await?;
                    prune_catalog_events(&transaction).await?;
                    Ok((transaction, response))
                }
            })
            .await
    }

    /// Read a bounded ordered batch of retained catalog events after one revision.
    pub async fn catalog_events(
        &self,
        watch: &WatchCatalog,
    ) -> SupervisorServiceResult<RetainedCatalogBatch> {
        let oldest = self.oldest_catalog_revision().await?;
        let current = self.catalog_revision().await?;
        if watch.after_revision < oldest {
            return Err(SupervisorServiceError::RevisionCompacted(
                RevisionCompactedDetails {
                    oldest_available_revision: oldest,
                    current_catalog_revision: current,
                    compact_snapshot_token: self.encode_cursor(current, 0),
                },
            ));
        }
        if watch.after_revision > current {
            return Err(SupervisorServiceError::Conflict(
                "catalog watch revision is newer than current history".into(),
            ));
        }
        let rows = self
            .read
            .query_all_raw(statement(
                "SELECT catalog_revision, event_kind, sandbox_lineage_id, operation_id FROM supervisor_catalog_event WHERE catalog_revision > ? ORDER BY catalog_revision LIMIT 100",
                vec![watch.after_revision.into()],
            ))
            .await?;
        let mut events = Vec::with_capacity(rows.len());
        let mut scanned_through = watch.after_revision;
        for row in rows {
            let revision = row.try_get::<i64>("", "catalog_revision")? as u64;
            scanned_through = revision;
            let event_kind: String = row.try_get("", "event_kind")?;
            let lineage_id = row
                .try_get::<Option<Vec<u8>>>("", "sandbox_lineage_id")?
                .map(fixed_16)
                .transpose()?;
            let operation_id = row
                .try_get::<Option<Vec<u8>>>("", "operation_id")?
                .map(fixed_operation_id)
                .transpose()?;
            if !watch.sandbox_lineage_ids.is_empty()
                && !lineage_id
                    .map(|value| watch.sandbox_lineage_ids.contains(&value))
                    .unwrap_or(false)
            {
                continue;
            }
            if !watch.operation_ids.is_empty()
                && !operation_id
                    .map(|value| watch.operation_ids.contains(&value))
                    .unwrap_or(false)
            {
                continue;
            }
            if !watch.event_families.is_empty()
                && !watch.event_families.iter().any(|family| {
                    event_kind == *family || event_kind.starts_with(&format!("{family}."))
                })
            {
                continue;
            }
            let sandbox = match lineage_id {
                Some(lineage_id) => self.sandbox_by_lineage(lineage_id, revision).await?,
                None => None,
            };
            let operation = match operation_id {
                Some(operation_id) => self.operation_optional(operation_id, revision).await?,
                None => None,
            };
            events.push(CatalogEvent {
                catalog_revision: revision,
                event_kind,
                sandbox,
                operation,
            });
        }
        Ok(RetainedCatalogBatch {
            events,
            scanned_through,
        })
    }

    /// Recover claims left around a process crash without replaying an ambiguous issued effect.
    pub async fn recover_incomplete_effects(&self) -> SupervisorServiceResult<()> {
        let uncertain = microsandbox_protocol::supervisor::SupervisorError {
            code: "effect_outcome_uncertain".into(),
            retry_class: microsandbox_protocol::supervisor::RetryClass::AfterInspect,
            safe_action: microsandbox_protocol::supervisor::SafeAction::Inspect,
            message: "an issued external effect requires state inspection before retry".into(),
            details: Vec::new(),
        };
        let encoded_uncertain = wire::encode(&uncertain).map_err(|_| {
            SupervisorServiceError::InvalidRequest("recovery error could not be encoded".into())
        })?;
        self.write
            .transaction(|transaction| {
                let encoded_uncertain = encoded_uncertain.clone();
                async move {
                    // A merely prepared effect was never handed to its executor and is safe to queue
                    // again. Ordinary issued effects stay fenced for external-state inspection;
                    // replacement effects use the exact old database identity as their commit fence.
                    transaction.execute_unprepared(
                        "UPDATE supervisor_operation SET lifecycle = 'pending', phase = 'recovered_before_issue', updated_at = CURRENT_TIMESTAMP WHERE lifecycle = 'running' AND operation_id IN (SELECT operation_id FROM supervisor_effect WHERE state = 'prepared')",
                    ).await?;
                    transaction.execute_unprepared(
                        "UPDATE supervisor_operation_attempt SET lifecycle = 'failed', completed_at = CURRENT_TIMESTAMP WHERE lifecycle = 'running' AND operation_id IN (SELECT operation_id FROM supervisor_effect WHERE state = 'prepared')",
                    ).await?;
                    transaction.execute_unprepared(
                        "UPDATE supervisor_effect SET state = 'failed', terminal_error = X'' WHERE state = 'prepared'",
                    ).await?;
                    let issued = transaction.query_all_raw(Statement::from_string(
                        DatabaseBackend::Sqlite,
                        "SELECT e.effect_id, e.operation_id, e.sandbox_lineage_id, e.external_receipt_or_evidence, o.sandbox_name, r.replaced_lineage_id, r.replaced_sandbox_id, r.new_isolation_profile, r.jail_limits_requested FROM supervisor_effect e JOIN supervisor_operation o ON o.operation_id = e.operation_id LEFT JOIN supervisor_replacement r ON r.operation_id = e.operation_id AND r.state = 'staged' WHERE e.state = 'issued'",
                    )).await?;
                    for row in issued {
                        let effect_id: Vec<u8> = row.try_get("", "effect_id")?;
                        let operation_id = fixed_operation_id(row.try_get("", "operation_id")?)?;
                        let lineage_id = fixed_16(row.try_get("", "sandbox_lineage_id")?)?;
                        let sandbox_name: String = row.try_get("", "sandbox_name")?;
                        let execution_receipt: Option<Vec<u8>> =
                            row.try_get("", "external_receipt_or_evidence")?;
                        let replaced_lineage = row
                            .try_get::<Option<Vec<u8>>>("", "replaced_lineage_id")?
                            .map(fixed_16)
                            .transpose()?;
                        if execution_receipt.is_some() || replaced_lineage.is_none() {
                            // Ordinary issued effects remain fenced while the effect executor
                            // inspects external state. An exact execution receipt skips that
                            // inference and lets recovery finalize the recorded outcome directly,
                            // including across a staged replacement boundary.
                            transaction.execute_raw(statement(
                                "UPDATE supervisor_operation SET lifecycle = 'recovering', phase = 'inspecting_issued_effect', progress_revision = progress_revision + 1, updated_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND lifecycle = 'running'",
                                vec![operation_id.0.to_vec().into()],
                            )).await?;
                            continue;
                        }
                        if let Some(replaced_lineage) = replaced_lineage {
                            let replaced_sandbox_id: Option<i32> = row.try_get("", "replaced_sandbox_id")?;
                            let prior_identity_survived = if let Some(replaced_sandbox_id) = replaced_sandbox_id {
                                transaction.query_one_raw(statement(
                                    "SELECT 1 AS present FROM sandbox WHERE id = ? AND name = ?",
                                    vec![replaced_sandbox_id.into(), sandbox_name.clone().into()],
                                )).await?.is_some()
                            } else {
                                false
                            };
                            if prior_identity_survived {
                                transaction.execute_raw(statement(
                                    "UPDATE supervisor_replacement SET state = 'rolled_back', resolved_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND state = 'staged'",
                                    vec![operation_id.0.to_vec().into()],
                                )).await?;
                            } else {
                                let isolation_profile: String = row.try_get("", "new_isolation_profile")?;
                                let replacement_limits: Option<Vec<u8>> = row.try_get("", "jail_limits_requested")?;
                                transaction.execute_raw(statement(
                                    "DELETE FROM sandbox_local_control WHERE sandbox_lineage_id = ?",
                                    vec![replaced_lineage.0.to_vec().into()],
                                )).await?;
                                transaction.execute_raw(statement(
                                    "INSERT INTO sandbox_local_control (sandbox_lineage_id, sandbox_id, sandbox_name, preferred_control_mode, desired_lifecycle, observed_lifecycle, intent_revision, desired_config_generation, isolation_profile, jail_limits_requested) VALUES (?, (SELECT id FROM sandbox WHERE name = ?), ?, 'supervised', 'running', 'uncertain', 1, 1, ?, ?)",
                                    vec![lineage_id.0.to_vec().into(), sandbox_name.clone().into(), sandbox_name.clone().into(), isolation_profile.into(), replacement_limits.into()],
                                )).await?;
                                transaction.execute_raw(statement(
                                    "UPDATE supervisor_replacement SET state = 'failed_after_commit', resolved_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND state = 'staged'",
                                    vec![operation_id.0.to_vec().into()],
                                )).await?;
                            }
                        }
                        transaction.execute_raw(statement(
                            "UPDATE supervisor_effect SET state = 'failed', observed_at = CURRENT_TIMESTAMP, terminal_error = ? WHERE effect_id = ? AND state = 'issued'",
                            vec![encoded_uncertain.clone().into(), effect_id.into()],
                        )).await?;
                        transaction.execute_raw(statement(
                            "UPDATE supervisor_operation SET lifecycle = 'failed', phase = 'effect_outcome_uncertain', progress_revision = progress_revision + 1, blocker = NULL, terminal_result_or_error = ?, terminal_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND lifecycle IN ('running', 'recovering')",
                            vec![encoded_uncertain.clone().into(), operation_id.0.to_vec().into()],
                        )).await?;
                        transaction.execute_raw(statement(
                            "UPDATE supervisor_operation_attempt SET lifecycle = 'failed', completed_at = CURRENT_TIMESTAMP, result_or_error = ? WHERE operation_id = ? AND lifecycle = 'running'",
                            vec![encoded_uncertain.clone().into(), operation_id.0.to_vec().into()],
                        )).await?;
                        transaction.execute_raw(statement(
                            "UPDATE sandbox_local_control SET observed_lifecycle = 'uncertain', updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id = ?",
                            vec![lineage_id.0.to_vec().into()],
                        )).await?;
                        let revision = next_catalog_revision(&transaction).await?;
                        let operation = query_operation(&transaction, operation_id).await?
                            .ok_or(SupervisorServiceError::OperationNotFound)?;
                        let record = operation_record(&operation, revision)?;
                        let body = wire::encode(&record).map_err(|_| {
                            SupervisorServiceError::InvalidRequest(
                                "recovery event could not be encoded".into(),
                            )
                        })?;
                        transaction.execute_raw(statement(
                            "INSERT INTO supervisor_catalog_event (catalog_revision, event_kind, sandbox_lineage_id, operation_id, body) VALUES (?, 'operation.failed', ?, ?, ?)",
                            vec![revision.into(), lineage_id.0.to_vec().into(), operation_id.0.to_vec().into(), body.into()],
                        )).await?;
                        prune_catalog_events(&transaction).await?;
                    }
                    Ok((transaction, ()))
                }
            })
            .await
    }

    /// Return issued effects that require external-state inspection after a supervisor restart.
    pub async fn recovering_effects(&self) -> SupervisorServiceResult<Vec<ClaimedOperation>> {
        let rows = self
            .read
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT o.operation_id, o.kind, o.sandbox_lineage_id, o.sandbox_name, o.target_runtime_boot_id, o.canonical_intent, e.effect_id FROM supervisor_operation o JOIN supervisor_effect e ON e.operation_id = o.operation_id WHERE o.lifecycle = 'recovering' AND e.state = 'issued' ORDER BY o.created_at, o.rowid",
            ))
            .await?;
        rows.into_iter()
            .map(|row| {
                Ok(ClaimedOperation {
                    operation_id: fixed_operation_id(row.try_get("", "operation_id")?)?,
                    kind: row.try_get("", "kind")?,
                    sandbox_lineage_id: fixed_16(row.try_get("", "sandbox_lineage_id")?)?,
                    sandbox_name: row.try_get("", "sandbox_name")?,
                    target_runtime_boot_id: row
                        .try_get::<Option<Vec<u8>>>("", "target_runtime_boot_id")?
                        .map(fixed_runtime_boot_id)
                        .transpose()?,
                    canonical_intent: row.try_get("", "canonical_intent")?,
                    effect_id: row.try_get("", "effect_id")?,
                    // Recovery inspects already-issued work and must never rematerialize or reuse
                    // one-shot input authority from its original attempt.
                    input_requirements: Vec::new(),
                })
            })
            .collect()
    }

    /// Project terminal database runs into supervisor ownership before reporting health or
    /// admitting another convergence decision. This catches crashes observed by the existing
    /// runtime reaper even when no SDK handle remains attached to the sandbox.
    pub async fn reconcile_terminated_runs(&self) -> SupervisorServiceResult<u64> {
        self.write
            .transaction(|transaction| async move {
                let rows = transaction
                    .query_all_raw(Statement::from_string(
                        DatabaseBackend::Sqlite,
                        "SELECT sr.id, sr.sandbox_lineage_id, c.desired_lifecycle, c.sandbox_id, s.ephemeral FROM supervisor_run sr JOIN run r ON r.id = sr.run_id JOIN sandbox_local_control c ON c.sandbox_lineage_id = sr.sandbox_lineage_id LEFT JOIN sandbox s ON s.id = c.sandbox_id WHERE sr.terminal_at IS NULL AND r.status = 'Terminated'",
                    ))
                    .await?;
                let mut reconciled = 0_u64;
                for row in rows {
                    let supervisor_run_id: i64 = row.try_get("", "id")?;
                    let lineage_id = fixed_16(row.try_get("", "sandbox_lineage_id")?)?;
                    let desired: String = row.try_get("", "desired_lifecycle")?;
                    let sandbox_id: Option<i32> = row.try_get("", "sandbox_id")?;
                    let ephemeral = row
                        .try_get::<Option<bool>>("", "ephemeral")?
                        .unwrap_or(false);
                    let observed = if desired == "running" { "failed" } else { "stopped" };
                    transaction
                        .execute_raw(statement(
                            "UPDATE supervisor_run SET observed_lifecycle = 'terminated', terminal_at = CURRENT_TIMESTAMP, terminal_disposition = 'runtime_exit' WHERE id = ? AND terminal_at IS NULL",
                            vec![supervisor_run_id.into()],
                        ))
                        .await?;
                    if ephemeral {
                        let mut target_identity = lineage_id.0.to_vec();
                        if let Some(sandbox_id) = sandbox_id {
                            target_identity.extend_from_slice(&sandbox_id.to_be_bytes());
                        }
                        transaction
                            .execute_raw(statement(
                                "INSERT OR IGNORE INTO supervisor_cleanup_obligation (cleanup_id, sandbox_lineage_id, supervisor_run_id, target_capability_identity, phase) VALUES (?, ?, ?, ?, 'pending')",
                                vec![new_operation_id().0.to_vec().into(), lineage_id.0.to_vec().into(), supervisor_run_id.into(), target_identity.into()],
                            ))
                            .await?;
                    }
                    transaction
                        .execute_raw(statement(
                            "UPDATE sandbox_local_control SET observed_lifecycle = ?, updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id = ? AND preferred_control_mode = 'supervised'",
                            vec![observed.into(), lineage_id.0.to_vec().into()],
                        ))
                        .await?;
                    let revision = next_catalog_revision(&transaction).await?;
                    transaction
                        .execute_raw(statement(
                            "INSERT INTO supervisor_catalog_event (catalog_revision, event_kind, sandbox_lineage_id, body) VALUES (?, 'sandbox.runtime_terminated', ?, ?)",
                            vec![revision.into(), lineage_id.0.to_vec().into(), wire::encode(&microsandbox_protocol::supervisor::Empty {}).unwrap_or_default().into()],
                        ))
                        .await?;
                    prune_catalog_events(&transaction).await?;
                    reconciled += 1;
                }
                Ok((transaction, reconciled))
            })
            .await
    }

    /// Return active supervised runtimes that have no lifecycle operation in flight.
    ///
    /// The caller must also observe process termination while holding both lifecycle locks.
    /// Neither a `Running` row nor a released lock is a kernel process-liveness observation.
    pub async fn active_runtime_monitors(&self) -> SupervisorServiceResult<Vec<MonitoredRuntime>> {
        let rows = self
            .read
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT sr.id AS supervisor_run_id, sr.run_id, r.pid, c.sandbox_id, sr.sandbox_lineage_id, c.sandbox_name FROM supervisor_run sr JOIN run r ON r.id = sr.run_id JOIN sandbox_local_control c ON c.sandbox_lineage_id = sr.sandbox_lineage_id WHERE sr.terminal_at IS NULL AND sr.control_mode = 'supervised' AND r.status = 'Running' AND c.preferred_control_mode = 'supervised' AND c.sandbox_id = r.sandbox_id AND NOT EXISTS (SELECT 1 FROM supervisor_operation o WHERE o.sandbox_lineage_id = sr.sandbox_lineage_id AND o.lifecycle IN ('pending', 'running', 'blocked', 'recovering')) ORDER BY sr.id",
            ))
            .await?;
        rows.into_iter()
            .map(|row| {
                Ok(MonitoredRuntime {
                    supervisor_run_id: row.try_get("", "supervisor_run_id")?,
                    run_id: row.try_get("", "run_id")?,
                    pid: row.try_get("", "pid")?,
                    sandbox_id: row.try_get("", "sandbox_id")?,
                    sandbox_lineage_id: fixed_16(row.try_get("", "sandbox_lineage_id")?)?,
                    sandbox_name: row.try_get("", "sandbox_name")?,
                })
            })
            .collect()
    }

    /// Commit one exact legacy supervised runtime after kernel-observed exit and free locks.
    ///
    /// Every identity and ownership predicate is rechecked inside the transaction. This makes a
    /// stale observation harmless if a replacement boot, ownership handoff, or operation won the
    /// race before the caller acquired both process locks.
    pub async fn finalize_unowned_runtime(
        &self,
        runtime: &MonitoredRuntime,
    ) -> SupervisorServiceResult<bool> {
        let runtime = runtime.clone();
        self.write
            .transaction(|transaction| {
                let runtime = runtime.clone();
                async move {
                let row = transaction
                    .query_one_raw(statement(
                        "SELECT c.desired_lifecycle, s.ephemeral FROM supervisor_run sr JOIN run r ON r.id = sr.run_id JOIN sandbox_local_control c ON c.sandbox_lineage_id = sr.sandbox_lineage_id JOIN sandbox s ON s.id = c.sandbox_id WHERE sr.id = ? AND sr.run_id = ? AND sr.sandbox_lineage_id = ? AND sr.terminal_at IS NULL AND sr.control_mode = 'supervised' AND r.status = 'Running' AND c.sandbox_id = ? AND c.sandbox_name = ? AND c.preferred_control_mode = 'supervised' AND r.pid IS ? AND sr.jail_plan_digest IS NULL AND (sr.process_identity IS NULL OR substr(sr.process_identity, 1, 8) != X'4d5342484f535431') AND NOT EXISTS (SELECT 1 FROM supervisor_resource_reservation reservation WHERE reservation.run_id = sr.run_id) AND NOT EXISTS (SELECT 1 FROM supervisor_operation o WHERE o.sandbox_lineage_id = sr.sandbox_lineage_id AND o.lifecycle IN ('pending', 'running', 'blocked', 'recovering'))",
                        vec![
                            runtime.supervisor_run_id.into(),
                            runtime.run_id.into(),
                            runtime.sandbox_lineage_id.0.to_vec().into(),
                            runtime.sandbox_id.into(),
                            runtime.sandbox_name.clone().into(),
                            runtime.pid.into(),
                        ],
                    ))
                    .await?;
                let Some(row) = row else {
                    return Ok((transaction, false));
                };
                let desired_lifecycle: String = row.try_get("", "desired_lifecycle")?;
                let ephemeral: bool = row.try_get("", "ephemeral")?;
                let stopped = desired_lifecycle != "running";

                // The caller checked kernel exit, not merely a released lock. This legacy path
                // must never retire a jailed/prepared run: those additionally require exact
                // cgroup emptiness and backing reconciliation before host reservations retire.
                let update = transaction
                    .execute_raw(statement(
                        "UPDATE run SET status = 'Terminated', termination_reason = 'InternalError', termination_detail = 'supervisor observed released runtime ownership', terminated_at = CURRENT_TIMESTAMP WHERE id = ? AND sandbox_id = ? AND status = 'Running'",
                        vec![runtime.run_id.into(), runtime.sandbox_id.into()],
                    ))
                    .await?;
                if update.rows_affected() != 1 {
                    return Ok((transaction, false));
                }
                transaction
                    .execute_raw(statement(
                        "UPDATE sandbox SET status = ?, active_config = NULL, network_slot = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                        vec![
                            if stopped { "Stopped" } else { "Crashed" }.into(),
                            runtime.sandbox_id.into(),
                        ],
                    ))
                    .await?;
                transaction
                    .execute_raw(statement(
                        "UPDATE supervisor_run SET observed_lifecycle = 'terminated', terminal_at = CURRENT_TIMESTAMP, terminal_disposition = 'runtime_ownership_released' WHERE id = ? AND run_id = ? AND terminal_at IS NULL",
                        vec![runtime.supervisor_run_id.into(), runtime.run_id.into()],
                    ))
                    .await?;
                transaction
                    .execute_raw(statement(
                        "UPDATE sandbox_local_control SET observed_lifecycle = ?, updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id = ? AND sandbox_id = ? AND preferred_control_mode = 'supervised'",
                        vec![
                            if stopped { "stopped" } else { "failed" }.into(),
                            runtime.sandbox_lineage_id.0.to_vec().into(),
                            runtime.sandbox_id.into(),
                        ],
                    ))
                    .await?;
                if ephemeral {
                    let mut target_identity = runtime.sandbox_lineage_id.0.to_vec();
                    target_identity.extend_from_slice(&runtime.sandbox_id.to_be_bytes());
                    transaction
                        .execute_raw(statement(
                            "INSERT OR IGNORE INTO supervisor_cleanup_obligation (cleanup_id, sandbox_lineage_id, supervisor_run_id, target_capability_identity, phase) VALUES (?, ?, ?, ?, 'pending')",
                            vec![
                                new_operation_id().0.to_vec().into(),
                                runtime.sandbox_lineage_id.0.to_vec().into(),
                                runtime.supervisor_run_id.into(),
                                target_identity.into(),
                            ],
                        ))
                        .await?;
                }
                let revision = next_catalog_revision(&transaction).await?;
                transaction
                    .execute_raw(statement(
                        "INSERT INTO supervisor_catalog_event (catalog_revision, event_kind, sandbox_lineage_id, body) VALUES (?, 'sandbox.runtime_terminated', ?, ?)",
                        vec![
                            revision.into(),
                            runtime.sandbox_lineage_id.0.to_vec().into(),
                            wire::encode(&microsandbox_protocol::supervisor::Empty {})
                                .unwrap_or_default()
                                .into(),
                        ],
                    ))
                    .await?;
                prune_catalog_events(&transaction).await?;
                    Ok((transaction, true))
                }
            })
            .await
    }

    /// Return interrupted cleanup claims to the durable pending queue after process restart.
    pub async fn recover_cleanup_obligations(&self) -> SupervisorServiceResult<()> {
        self.write
            .execute_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "UPDATE supervisor_cleanup_obligation SET phase = 'pending', next_retry_at = NULL WHERE terminal_result IS NULL AND phase = 'running'",
            ))
            .await?;
        Ok(())
    }

    /// Claim one due cleanup obligation without holding a database transaction across I/O.
    pub async fn claim_next_cleanup_obligation(
        &self,
    ) -> SupervisorServiceResult<Option<ClaimedCleanup>> {
        self.write
            .transaction(|transaction| async move {
                let row = transaction
                    .query_one_raw(Statement::from_string(
                        DatabaseBackend::Sqlite,
                        "SELECT o.cleanup_id, o.sandbox_lineage_id, c.sandbox_id, c.sandbox_name FROM supervisor_cleanup_obligation o JOIN sandbox_local_control c ON c.sandbox_lineage_id = o.sandbox_lineage_id WHERE o.terminal_result IS NULL AND o.phase = 'pending' AND (o.next_retry_at IS NULL OR o.next_retry_at <= CURRENT_TIMESTAMP) ORDER BY o.rowid LIMIT 1",
                    ))
                    .await?;
                let Some(row) = row else {
                    return Ok((transaction, None));
                };
                let cleanup_id: Vec<u8> = row.try_get("", "cleanup_id")?;
                let result = transaction
                    .execute_raw(statement(
                        "UPDATE supervisor_cleanup_obligation SET phase = 'running', attempt_count = attempt_count + 1, next_retry_at = NULL WHERE cleanup_id = ? AND terminal_result IS NULL AND phase = 'pending'",
                        vec![cleanup_id.clone().into()],
                    ))
                    .await?;
                if result.rows_affected() != 1 {
                    return Ok((transaction, None));
                }
                Ok((
                    transaction,
                    Some(ClaimedCleanup {
                        cleanup_id,
                        sandbox_lineage_id: fixed_16(row.try_get("", "sandbox_lineage_id")?)?,
                        sandbox_id: row.try_get("", "sandbox_id")?,
                        sandbox_name: row.try_get("", "sandbox_name")?,
                    }),
                ))
            })
            .await
    }

    /// Persist one cleanup outcome and release lineage only after target absence is proven.
    pub async fn complete_cleanup_obligation(
        &self,
        claimed: &ClaimedCleanup,
        resolution: CleanupResolution,
        detail: &str,
    ) -> SupervisorServiceResult<()> {
        let cleanup_id = claimed.cleanup_id.clone();
        let lineage_id = claimed.sandbox_lineage_id;
        let sandbox_id = claimed.sandbox_id;
        let detail = wire::encode(&detail).map_err(|_| {
            SupervisorServiceError::InvalidRequest("cleanup result could not be encoded".into())
        })?;
        match resolution {
            CleanupResolution::Retry => {
                let result = self
                    .write
                    .execute_raw(statement(
                        "UPDATE supervisor_cleanup_obligation SET phase = 'pending', next_retry_at = datetime('now', '+1 second') WHERE cleanup_id = ? AND terminal_result IS NULL AND phase = 'running'",
                        vec![cleanup_id.into()],
                    ))
                    .await?;
                if result.rows_affected() != 1 {
                    return Err(SupervisorServiceError::Conflict(
                        "cleanup obligation was not available for retry".into(),
                    ));
                }
                Ok(())
            }
            CleanupResolution::Canceled => {
                let result = self
                    .write
                    .execute_raw(statement(
                        "UPDATE supervisor_cleanup_obligation SET phase = 'canceled', terminal_result = ? WHERE cleanup_id = ? AND terminal_result IS NULL AND phase = 'running'",
                        vec![detail.into(), cleanup_id.into()],
                    ))
                    .await?;
                if result.rows_affected() != 1 {
                    return Err(SupervisorServiceError::Conflict(
                        "cleanup obligation was not available for cancellation".into(),
                    ));
                }
                Ok(())
            }
            CleanupResolution::Completed => {
                self.write
                    .transaction(|transaction| {
                        let cleanup_id = cleanup_id.clone();
                        let detail = detail.clone();
                        async move {
                            if let Some(sandbox_id) = sandbox_id
                                && transaction
                                    .query_one_raw(statement(
                                        "SELECT 1 AS present FROM sandbox WHERE id = ?",
                                        vec![sandbox_id.into()],
                                    ))
                                    .await?
                                    .is_some()
                            {
                                return Err(SupervisorServiceError::Conflict(
                                    "cleanup target still exists after a completed cleanup attempt"
                                        .into(),
                                ));
                            }
                            let revision = next_catalog_revision(&transaction).await?;
                            let fingerprint =
                                request_fingerprint("supervisor.cleanup", &cleanup_id);
                            let final_operation_id = transaction
                                .query_one_raw(statement(
                                    "SELECT operation_id FROM supervisor_operation WHERE sandbox_lineage_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                                    vec![lineage_id.0.to_vec().into()],
                                ))
                                .await?
                                .map(|row| row.try_get::<Vec<u8>>("", "operation_id"))
                                .transpose()?
                                .unwrap_or_else(|| cleanup_id.clone());
                            let result = transaction
                                .execute_raw(statement(
                                    "UPDATE supervisor_cleanup_obligation SET phase = 'completed', terminal_result = ? WHERE cleanup_id = ? AND terminal_result IS NULL AND phase = 'running'",
                                    vec![detail.into(), cleanup_id.clone().into()],
                                ))
                                .await?;
                            if result.rows_affected() != 1 {
                                return Err(SupervisorServiceError::Conflict(
                                    "cleanup obligation was not available for completion".into(),
                                ));
                            }
                            transaction
                                .execute_raw(statement(
                                    "INSERT OR REPLACE INTO supervisor_deletion_tombstone (sandbox_lineage_id, final_operation_id, request_replay_digest, final_catalog_revision, retain_until) VALUES (?, ?, ?, ?, datetime('now', '+30 days'))",
                                    vec![lineage_id.0.to_vec().into(), final_operation_id.into(), fingerprint.into(), revision.into()],
                                ))
                                .await?;
                            transaction
                                .execute_raw(statement(
                                    "DELETE FROM sandbox_local_control WHERE sandbox_lineage_id = ? AND sandbox_id IS NULL AND preferred_control_mode = 'supervised'",
                                    vec![lineage_id.0.to_vec().into()],
                                ))
                                .await?;
                            transaction
                                .execute_raw(statement(
                                    "INSERT INTO supervisor_catalog_event (catalog_revision, event_kind, sandbox_lineage_id, body) VALUES (?, 'sandbox.cleanup_completed', ?, ?)",
                                    vec![revision.into(), lineage_id.0.to_vec().into(), wire::encode(&microsandbox_protocol::supervisor::Empty {}).unwrap_or_default().into()],
                                ))
                                .await?;
                            prune_catalog_events(&transaction).await?;
                            Ok((transaction, ()))
                        }
                    })
                    .await
            }
        }
    }

    /// Claim one pending operation whose sandbox lane has no active reconciler.
    pub async fn claim_next_operation(&self) -> SupervisorServiceResult<Option<ClaimedOperation>> {
        self.write
            .transaction(|transaction| async move {
                let row = transaction.query_one_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    "SELECT o.operation_id, o.kind, o.sandbox_lineage_id, o.canonical_intent, o.sandbox_name, (SELECT r.runtime_boot_id FROM supervisor_run r WHERE r.sandbox_lineage_id = o.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS target_runtime_boot_id FROM supervisor_operation o WHERE o.lifecycle = 'pending' AND NOT EXISTS (SELECT 1 FROM supervisor_operation active WHERE active.sandbox_name = o.sandbox_name AND active.operation_id != o.operation_id AND active.lifecycle IN ('running', 'recovering')) ORDER BY o.created_at, o.rowid LIMIT 1",
                )).await?;
                let Some(row) = row else {
                    return Ok((transaction, None));
                };
                let operation_id = fixed_operation_id(row.try_get("", "operation_id")?)?;
                let lineage_id = fixed_16(row.try_get("", "sandbox_lineage_id")?)?;
                let kind: String = row.try_get("", "kind")?;
                let canonical_intent: Vec<u8> = row.try_get("", "canonical_intent")?;
                let sandbox_name: String = row.try_get("", "sandbox_name")?;
                let target_runtime_boot_id = row
                    .try_get::<Option<Vec<u8>>>("", "target_runtime_boot_id")?
                    .map(fixed_runtime_boot_id)
                    .transpose()?;
                let attempt_id = new_operation_id().0.to_vec();
                let effect_id = new_operation_id().0.to_vec();
                let digest = request_fingerprint(&kind, &canonical_intent);
                transaction.execute_raw(statement(
                    "UPDATE supervisor_operation SET lifecycle = 'running', phase = 'effect_prepared', attempt_count = attempt_count + 1, progress_revision = progress_revision + 1, target_runtime_boot_id = ?, updated_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND lifecycle = 'pending'",
                    vec![target_runtime_boot_id.map(|boot| boot.0.to_vec()).into(), operation_id.0.to_vec().into()],
                )).await?;
                transaction.execute_raw(statement(
                    "INSERT INTO supervisor_operation_attempt (operation_attempt_id, operation_id, attempt_number, starting_phase, lifecycle) SELECT ?, operation_id, attempt_count, 'effect_prepared', 'running' FROM supervisor_operation WHERE operation_id = ?",
                    vec![attempt_id.clone().into(), operation_id.0.to_vec().into()],
                )).await?;
                transaction.execute_raw(statement(
                    "INSERT INTO supervisor_effect (effect_id, operation_id, operation_attempt_id, sandbox_lineage_id, kind, target_identity, canonical_effect_digest, state) VALUES (?, ?, ?, ?, ?, ?, ?, 'prepared')",
                    vec![effect_id.clone().into(), operation_id.0.to_vec().into(), attempt_id.into(), lineage_id.0.to_vec().into(), kind.clone().into(), target_runtime_boot_id.map(|boot| boot.0.to_vec()).unwrap_or_else(|| lineage_id.0.to_vec()).into(), digest.into()],
                )).await?;
                let requirement_rows = transaction.query_all_raw(statement(
                    "SELECT non_secret_constraints FROM supervisor_input_requirement WHERE operation_id = ? AND materialization_state = 'required' ORDER BY input_slot_id",
                    vec![operation_id.0.to_vec().into()],
                )).await?;
                let input_requirements = requirement_rows.into_iter().map(|row| {
                    let bytes: Vec<u8> = row.try_get("", "non_secret_constraints")?;
                    decode_stored(&bytes, "transient input requirement")
                }).collect::<SupervisorServiceResult<Vec<_>>>()?;
                Ok((transaction, Some(ClaimedOperation {
                    operation_id,
                    kind,
                    sandbox_lineage_id: lineage_id,
                    sandbox_name,
                    target_runtime_boot_id,
                    canonical_intent,
                    effect_id,
                    input_requirements,
                })))
            })
            .await
    }

    /// Mark the exact prepared effect as handed to its executor.
    pub async fn mark_effect_issued(&self, effect_id: &[u8]) -> SupervisorServiceResult<()> {
        let result = self
            .write
            .execute_raw(statement(
                "UPDATE supervisor_effect SET state = 'issued', issued_at = CURRENT_TIMESTAMP WHERE effect_id = ? AND state = 'prepared'",
                vec![effect_id.to_vec().into()],
            ))
            .await?;
        if result.rows_affected() != 1 {
            return Err(SupervisorServiceError::Conflict(
                "prepared supervisor effect was not available for issue".into(),
            ));
        }
        Ok(())
    }

    /// Persist the exact successful executor outcome before the operation is finalized.
    ///
    /// This receipt closes the ordinary supervisor-crash window between returning from the
    /// external effect and atomically publishing the operation's terminal catalog state. An
    /// `issued` effect with this receipt can be completed after restart without issuing the
    /// external mutation again.
    pub async fn record_effect_execution_receipt(
        &self,
        claimed: &ClaimedOperation,
        effect: &ExecutedEffect,
    ) -> SupervisorServiceResult<()> {
        let encoded = wire::encode(effect).map_err(|_| {
            SupervisorServiceError::InvalidRequest(
                "effect execution receipt could not be encoded".into(),
            )
        })?;
        let result = self
            .write
            .execute_raw(statement(
                "UPDATE supervisor_effect SET external_receipt_or_evidence = ? WHERE effect_id = ? AND operation_id = ? AND state = 'issued'",
                vec![
                    encoded.into(),
                    claimed.effect_id.clone().into(),
                    claimed.operation_id.0.to_vec().into(),
                ],
            ))
            .await?;
        if result.rows_affected() != 1 {
            return Err(SupervisorServiceError::Conflict(
                "issued supervisor effect was not available for receipt recording".into(),
            ));
        }
        Ok(())
    }

    /// Load a successful executor receipt for one still-issued effect, when present.
    pub async fn effect_execution_receipt(
        &self,
        claimed: &ClaimedOperation,
    ) -> SupervisorServiceResult<Option<ExecutedEffect>> {
        let row = self
            .read
            .query_one_raw(statement(
                "SELECT external_receipt_or_evidence FROM supervisor_effect WHERE effect_id = ? AND operation_id = ? AND state = 'issued'",
                vec![
                    claimed.effect_id.clone().into(),
                    claimed.operation_id.0.to_vec().into(),
                ],
            ))
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let Some(encoded) = row.try_get::<Option<Vec<u8>>>("", "external_receipt_or_evidence")?
        else {
            return Ok(None);
        };
        decode_stored(&encoded, "effect execution receipt").map(Some)
    }

    /// Publish one best-effort typed progress sample for an active operation.
    ///
    /// Progress is intentionally a latest-value projection rather than an unbounded durable log.
    /// Slow watchers may coalesce samples, matching the existing SDK progress-stream contract.
    pub async fn record_operation_progress(
        &self,
        operation_id: OperationId,
        progress: VersionedDocument,
    ) -> SupervisorServiceResult<()> {
        let encoded = wire::encode(&progress).map_err(|_| {
            SupervisorServiceError::InvalidRequest("operation progress could not be encoded".into())
        })?;
        self.write
            .execute_raw(statement(
                "UPDATE supervisor_operation SET structured_progress = ?, progress_revision = progress_revision + 1, updated_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND lifecycle = 'running'",
                vec![encoded.into(), operation_id.0.to_vec().into()],
            ))
            .await?;
        Ok(())
    }

    /// Commit one executor outcome and its terminal operation event atomically.
    pub async fn complete_effect(
        &self,
        claimed: &ClaimedOperation,
        outcome: Result<ExecutedEffect, microsandbox_protocol::supervisor::SupervisorError>,
    ) -> SupervisorServiceResult<OperationRecord> {
        let operation_id = claimed.operation_id;
        let effect_id = claimed.effect_id.clone();
        let sandbox_name = claimed.sandbox_name.clone();
        let sandbox_lineage_id = claimed.sandbox_lineage_id;
        let operation_kind = claimed.kind.clone();
        let direct_handoff = operation_kind == "sandbox.start"
            && wire::decode_record::<Mutation<StartSandboxIntent>>(&claimed.canonical_intent)
                .map_err(|_| {
                    SupervisorServiceError::InvalidRequest("stored start intent is invalid".into())
                })?
                .intent
                .control_mode
                == Some(LocalControlMode::Direct);
        let operation_fingerprint = request_fingerprint(&operation_kind, &claimed.canonical_intent);
        let fork_children = if operation_kind == "sandbox.fork" {
            Some(
                wire::decode_record::<Mutation<ForkSandboxIntent>>(&claimed.canonical_intent)
                    .map_err(|_| {
                        SupervisorServiceError::InvalidRequest(
                            "stored fork intent is invalid".into(),
                        )
                    })?
                    .intent
                    .children,
            )
        } else {
            None
        };
        let fork_result = if operation_kind == "sandbox.fork" {
            outcome
                .as_ref()
                .ok()
                .map(|effect| {
                    wire::decode_record::<ForkSandboxResult>(&effect.result.cbor).map_err(|_| {
                        SupervisorServiceError::InvalidRequest(
                            "fork operation result is invalid".into(),
                        )
                    })
                })
                .transpose()?
        } else {
            None
        };
        self.write
            .transaction(|transaction| {
                let outcome = outcome.clone();
                let effect_id = effect_id.clone();
                let sandbox_name = sandbox_name.clone();
                let operation_kind = operation_kind.clone();
                let operation_fingerprint = operation_fingerprint.clone();
                let fork_children = fork_children.clone();
                let fork_result = fork_result.clone();
                async move {
                    let revision = next_catalog_revision(&transaction).await?;
                    let observed_runtime = outcome.as_ref().ok().and_then(|effect| effect.runtime.clone());
                    let observed_child_runtimes = outcome
                        .as_ref()
                        .ok()
                        .map(|effect| effect.child_runtimes.clone())
                        .unwrap_or_default();
                    let uncertain = outcome
                        .as_ref()
                        .err()
                        .is_some_and(|error| error.code == "effect_outcome_uncertain");
                    let (lifecycle, phase, terminal, effect_state) = match outcome {
                        Ok(effect) => (
                            "succeeded",
                            "completed",
                            wire::encode(&effect.result).map_err(|_| SupervisorServiceError::InvalidRequest("operation result could not be encoded".into()))?,
                            "observed",
                        ),
                        Err(error) => (
                            "failed",
                            if uncertain { "effect_outcome_uncertain" } else { "failed" },
                            wire::encode(&error).map_err(|_| SupervisorServiceError::InvalidRequest("operation error could not be encoded".into()))?,
                            "failed",
                        ),
                    };
                    let effect_update = transaction.execute_raw(statement(
                        "UPDATE supervisor_effect SET state = ?, observed_at = CURRENT_TIMESTAMP, external_receipt_or_evidence = ? WHERE effect_id = ? AND state = 'issued'",
                        vec![effect_state.into(), terminal.clone().into(), effect_id.clone().into()],
                    )).await?;
                    if effect_update.rows_affected() != 1 {
                        return Err(SupervisorServiceError::Conflict(
                            "issued supervisor effect was already finalized".into(),
                        ));
                    }
                    let operation_update = transaction.execute_raw(statement(
                        "UPDATE supervisor_operation SET lifecycle = ?, phase = ?, progress_revision = progress_revision + 1, terminal_result_or_error = ?, terminal_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND lifecycle IN ('running', 'recovering')",
                        vec![lifecycle.into(), phase.into(), terminal.into(), operation_id.0.to_vec().into()],
                    )).await?;
                    if operation_update.rows_affected() != 1 {
                        return Err(SupervisorServiceError::Conflict(
                            "supervisor operation was already finalized".into(),
                        ));
                    }
                    transaction.execute_raw(statement(
                        "UPDATE supervisor_operation_attempt SET lifecycle = ?, completed_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND lifecycle = 'running'",
                        vec![lifecycle.into(), operation_id.0.to_vec().into()],
                    )).await?;
                    let replacement = transaction.query_one_raw(statement(
                        "SELECT replaced_lineage_id, replaced_sandbox_id, new_isolation_profile, jail_limits_requested FROM supervisor_replacement WHERE operation_id = ? AND state = 'staged'",
                        vec![operation_id.0.to_vec().into()],
                    )).await?;
                    if let Some(replacement) = &replacement {
                        let replaced_lineage = fixed_16(replacement.try_get("", "replaced_lineage_id")?)?;
                        let replaced_sandbox_id: Option<i32> = replacement.try_get("", "replaced_sandbox_id")?;
                        let isolation_profile: String = replacement.try_get("", "new_isolation_profile")?;
                        let replacement_limits: Option<Vec<u8>> = replacement.try_get("", "jail_limits_requested")?;
                        let prior_identity_survived = if let Some(replaced_sandbox_id) = replaced_sandbox_id {
                            transaction.query_one_raw(statement(
                                "SELECT 1 AS present FROM sandbox WHERE id = ? AND name = ?",
                                vec![replaced_sandbox_id.into(), sandbox_name.clone().into()],
                            )).await?.is_some()
                        } else {
                            false
                        };
                        if lifecycle == "succeeded" || !prior_identity_survived {
                            // The destructive replacement boundary committed. Publish the new
                            // lineage only after the direct engine has released the old identity.
                            transaction.execute_raw(statement(
                                "DELETE FROM sandbox_local_control WHERE sandbox_lineage_id = ?",
                                vec![replaced_lineage.0.to_vec().into()],
                            )).await?;
                            transaction.execute_raw(statement(
                                "INSERT INTO sandbox_local_control (sandbox_lineage_id, sandbox_id, sandbox_name, preferred_control_mode, desired_lifecycle, observed_lifecycle, intent_revision, desired_config_generation, isolation_profile, jail_limits_requested) VALUES (?, (SELECT id FROM sandbox WHERE name = ?), ?, 'supervised', 'running', ?, 1, 1, ?, ?)",
                                vec![sandbox_lineage_id.0.to_vec().into(), sandbox_name.clone().into(), sandbox_name.clone().into(), if lifecycle == "succeeded" { "running" } else { "failed" }.into(), isolation_profile.into(), replacement_limits.into()],
                            )).await?;
                            transaction.execute_raw(statement(
                                "UPDATE supervisor_replacement SET state = ?, resolved_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND state = 'staged'",
                                vec![if lifecycle == "succeeded" { "committed" } else { "failed_after_commit" }.into(), operation_id.0.to_vec().into()],
                            )).await?;
                        } else {
                            // Preparation failed before direct replacement crossed its destructive
                            // boundary. The exact previous row and runtime remain authoritative.
                            transaction.execute_raw(statement(
                                "UPDATE supervisor_replacement SET state = 'rolled_back', resolved_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND state = 'staged'",
                                vec![operation_id.0.to_vec().into()],
                            )).await?;
                        }
                    }
                    if lifecycle != "succeeded"
                        && !uncertain
                        && replacement.is_none()
                        && matches!(operation_kind.as_str(), "sandbox.create" | "snapshot.restore")
                        && transaction.query_one_raw(statement(
                            "SELECT 1 AS present FROM sandbox WHERE name = ?",
                            vec![sandbox_name.clone().into()],
                        )).await?.is_none()
                    {
                        // A failed non-replacement create with no materialized sandbox owns no
                        // resource name. Keep its operation/request history, but release the
                        // provisional catalog row so an ordinary future create can use the name.
                        transaction.execute_raw(statement(
                            "DELETE FROM sandbox_local_control WHERE sandbox_lineage_id = ? AND sandbox_id IS NULL",
                            vec![sandbox_lineage_id.0.to_vec().into()],
                        )).await?;
                    }
                    if lifecycle == "succeeded" {
                        transaction.execute_raw(statement(
                            "UPDATE supervisor_input_requirement SET materialization_state = 'materialized', materialized_by_effect_id = ?, materialized_at = CURRENT_TIMESTAMP WHERE operation_id = ? AND materialization_state = 'required'",
                            vec![effect_id.clone().into(), operation_id.0.to_vec().into()],
                        )).await?;
                        transaction.execute_raw(statement(
                            "UPDATE sandbox_local_control SET sandbox_id = (SELECT id FROM sandbox WHERE name = ?), updated_at = CURRENT_TIMESTAMP WHERE sandbox_name = ?",
                            vec![sandbox_name.clone().into(), sandbox_name.clone().into()],
                        )).await?;
                        if let Some(children) = &fork_children {
                            for child in children {
                                let child_succeeded = fork_result.as_ref().is_some_and(|result| {
                                    result.children.iter().any(|outcome| {
                                        outcome.name == child.name && outcome.error.is_none()
                                    })
                                });
                                let materialized = transaction.query_one_raw(statement(
                                    "SELECT id FROM sandbox WHERE name = ?",
                                    vec![child.name.clone().into()],
                                )).await?;
                                if let Some(materialized) = materialized {
                                    let sandbox_id: i32 = materialized.try_get("", "id")?;
                                    transaction.execute_raw(statement(
                                        "UPDATE sandbox_local_control SET sandbox_id = ?, observed_lifecycle = ?, updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id = ?",
                                        vec![sandbox_id.into(), if child_succeeded { "running" } else { "failed" }.into(), child.sandbox_lineage_id.0.to_vec().into()],
                                    )).await?;
                                    if child_succeeded
                                        && let Some(child_runtime) = observed_child_runtimes
                                            .iter()
                                            .find(|entry| {
                                                entry.sandbox_lineage_id
                                                    == child.sandbox_lineage_id
                                            })
                                            .map(|entry| &entry.runtime)
                                    {
                                        transaction.execute_raw(statement(
                                            "UPDATE supervisor_run SET observed_lifecycle = 'terminated', terminal_at = CURRENT_TIMESTAMP, terminal_disposition = 'superseded' WHERE sandbox_lineage_id = ? AND terminal_at IS NULL AND runtime_boot_id != ?",
                                            vec![child.sandbox_lineage_id.0.to_vec().into(), child_runtime.runtime_boot_id.0.to_vec().into()],
                                        )).await?;
                                        transaction.execute_raw(statement(
                                            "INSERT INTO supervisor_run (run_id, sandbox_lineage_id, control_mode, runtime_boot_id, launch_attempt_id, observed_lifecycle, active_config_generation, runtime_revision, process_identity, agent_endpoint, activated_at) VALUES (?, ?, 'supervised', ?, ?, ?, (SELECT desired_config_generation FROM sandbox_local_control WHERE sandbox_lineage_id = ?), ?, ?, ?, CURRENT_TIMESTAMP) ON CONFLICT(runtime_boot_id) DO UPDATE SET run_id = excluded.run_id, observed_lifecycle = excluded.observed_lifecycle, active_config_generation = excluded.active_config_generation, runtime_revision = excluded.runtime_revision, process_identity = COALESCE(supervisor_run.process_identity, excluded.process_identity), agent_endpoint = excluded.agent_endpoint, terminal_at = NULL, terminal_disposition = NULL",
                                            vec![
                                                child_runtime.run_id.into(),
                                                child.sandbox_lineage_id.0.to_vec().into(),
                                                child_runtime.runtime_boot_id.0.to_vec().into(),
                                                None::<Vec<u8>>.into(),
                                                child_runtime.lifecycle.clone().into(),
                                                child.sandbox_lineage_id.0.to_vec().into(),
                                                child_runtime.runtime_revision.into(),
                                                child_runtime.pid.to_be_bytes().to_vec().into(),
                                                child_runtime.agent_endpoint.clone().into(),
                                            ],
                                        )).await?;
                                    }
                                } else {
                                    transaction.execute_raw(statement(
                                        "DELETE FROM sandbox_local_control WHERE sandbox_lineage_id = ? AND sandbox_id IS NULL",
                                        vec![child.sandbox_lineage_id.0.to_vec().into()],
                                    )).await?;
                                }
                            }
                        }
                        if let Some(runtime) = &observed_runtime {
                            // A newly observed boot supersedes any older nonterminal boot for this
                            // lineage. The database run id, peer PID, boot id, and control revision
                            // all came from one identity-verified control session.
                            transaction.execute_raw(statement(
                                "UPDATE supervisor_run SET observed_lifecycle = 'terminated', terminal_at = CURRENT_TIMESTAMP, terminal_disposition = 'superseded' WHERE sandbox_lineage_id = ? AND terminal_at IS NULL AND runtime_boot_id != ?",
                                vec![claimed.sandbox_lineage_id.0.to_vec().into(), runtime.runtime_boot_id.0.to_vec().into()],
                            )).await?;
                            let launch_attempt = matches!(operation_kind.as_str(), "sandbox.create" | "sandbox.start" | "sandbox.restart" | "snapshot.restore")
                                .then(|| effect_id.clone());
                            transaction.execute_raw(statement(
                                "INSERT INTO supervisor_run (run_id, sandbox_lineage_id, control_mode, runtime_boot_id, launch_attempt_id, observed_lifecycle, active_config_generation, runtime_revision, process_identity, agent_endpoint, activated_at) VALUES (?, ?, 'supervised', ?, ?, ?, (SELECT desired_config_generation FROM sandbox_local_control WHERE sandbox_lineage_id = ?), ?, ?, ?, CURRENT_TIMESTAMP) ON CONFLICT(runtime_boot_id) DO UPDATE SET run_id = excluded.run_id, observed_lifecycle = excluded.observed_lifecycle, active_config_generation = excluded.active_config_generation, runtime_revision = excluded.runtime_revision, process_identity = COALESCE(supervisor_run.process_identity, excluded.process_identity), agent_endpoint = excluded.agent_endpoint, terminal_at = NULL, terminal_disposition = NULL",
                                vec![runtime.run_id.into(), claimed.sandbox_lineage_id.0.to_vec().into(), runtime.runtime_boot_id.0.to_vec().into(), launch_attempt.into(), runtime.lifecycle.clone().into(), claimed.sandbox_lineage_id.0.to_vec().into(), runtime.runtime_revision.into(), runtime.pid.to_be_bytes().to_vec().into(), runtime.agent_endpoint.clone().into()],
                            )).await?;
                        }
                    } else if let Some(children) = &fork_children {
                        for child in children {
                            let materialized = transaction.query_one_raw(statement(
                                "SELECT id FROM sandbox WHERE name = ?",
                                vec![child.name.clone().into()],
                            )).await?;
                            if let Some(materialized) = materialized {
                                let sandbox_id: i32 = materialized.try_get("", "id")?;
                                transaction.execute_raw(statement(
                                    "UPDATE sandbox_local_control SET sandbox_id = ?, observed_lifecycle = 'failed', updated_at = CURRENT_TIMESTAMP WHERE sandbox_lineage_id = ?",
                                    vec![sandbox_id.into(), child.sandbox_lineage_id.0.to_vec().into()],
                                )).await?;
                            } else {
                                transaction.execute_raw(statement(
                                    "DELETE FROM sandbox_local_control WHERE sandbox_lineage_id = ? AND sandbox_id IS NULL",
                                    vec![child.sandbox_lineage_id.0.to_vec().into()],
                                )).await?;
                            }
                        }
                    }
                    // `sandbox.drain` initiates graceful shutdown and returns before exit. Keep
                    // the run active and monitored whenever a `Running` catalog run still exists;
                    // exit reconciliation transitions it to `stopped` once termination is observed.
                    let drain_still_active = if lifecycle == "succeeded"
                        && operation_kind == "sandbox.drain"
                    {
                        transaction
                            .query_one_raw(statement(
                                "SELECT 1 AS active FROM sandbox_local_control c JOIN run r ON r.sandbox_id = c.sandbox_id WHERE c.sandbox_lineage_id = ? AND r.status = 'Running' LIMIT 1",
                                vec![claimed.sandbox_lineage_id.0.to_vec().into()],
                            ))
                            .await?
                            .is_some()
                    } else {
                        false
                    };
                    let observed = if lifecycle == "succeeded" && direct_handoff {
                        Some("stopped")
                    } else if lifecycle == "succeeded" {
                        match operation_kind.as_str() {
                            "sandbox.create" | "sandbox.start" | "sandbox.restart" | "sandbox.resume" | "snapshot.restore" => Some("running"),
                            "sandbox.stop" | "sandbox.kill" => Some("stopped"),
                            "sandbox.drain" => Some(if drain_still_active { "stopping" } else { "stopped" }),
                            "sandbox.remove" => Some("absent"),
                            "sandbox.pause" => Some("paused"),
                            _ => None,
                        }
                    } else if uncertain && matches!(operation_kind.as_str(),
                        "sandbox.create" | "sandbox.start" | "sandbox.restart" | "sandbox.stop" |
                        "sandbox.drain" | "sandbox.kill" | "sandbox.remove" | "sandbox.pause" |
                        "sandbox.resume" | "snapshot.restore"
                    ) {
                        Some("uncertain")
                    } else if matches!(operation_kind.as_str(),
                        "sandbox.create" | "sandbox.start" | "sandbox.restart" | "sandbox.stop" |
                        "sandbox.drain" | "sandbox.kill" | "sandbox.remove" | "sandbox.pause" |
                        "sandbox.resume" | "snapshot.restore"
                    ) {
                        Some("failed")
                    } else {
                        None
                    };
                    if let Some(observed) = observed
                        && !(replacement.is_some() && lifecycle != "succeeded")
                    {
                        if direct_handoff && lifecycle == "succeeded" {
                            // Commit ownership release only after the no-op handoff effect has a
                            // successful durable receipt. Failure must retain the supervisor
                            // fence, especially when confinement cannot be enforced.
                            transaction.execute_raw(statement(
                                "UPDATE sandbox_local_control SET preferred_control_mode = 'direct', desired_lifecycle = 'stopped', observed_lifecycle = 'stopped', updated_at = CURRENT_TIMESTAMP WHERE sandbox_name = ?",
                                vec![sandbox_name.clone().into()],
                            )).await?;
                        } else {
                            transaction.execute_raw(statement(
                                "UPDATE sandbox_local_control SET observed_lifecycle = ?, updated_at = CURRENT_TIMESTAMP WHERE sandbox_name = ?",
                                vec![observed.into(), sandbox_name.clone().into()],
                            )).await?;
                        }
                    }
                    let terminate_run = lifecycle == "succeeded"
                        && (matches!(operation_kind.as_str(), "sandbox.stop" | "sandbox.kill" | "sandbox.remove")
                            || (operation_kind == "sandbox.drain" && !drain_still_active));
                    if terminate_run {
                        transaction.execute_raw(statement(
                            "UPDATE supervisor_run SET observed_lifecycle = 'terminated', terminal_at = CURRENT_TIMESTAMP, terminal_disposition = ? WHERE sandbox_lineage_id = ? AND terminal_at IS NULL",
                            vec![operation_kind.clone().into(), claimed.sandbox_lineage_id.0.to_vec().into()],
                        )).await?;
                    }
                    if terminate_run && matches!(operation_kind.as_str(), "sandbox.stop" | "sandbox.drain" | "sandbox.kill") {
                        // The runtime intentionally leaves supervisor-owned ephemeral state in
                        // place. Enqueue its exact terminal run before publishing completion so a
                        // process crash can only delay cleanup, never lose ownership of it.
                        transaction.execute_raw(statement(
                            "INSERT OR IGNORE INTO supervisor_cleanup_obligation (cleanup_id, sandbox_lineage_id, supervisor_run_id, target_capability_identity, phase) SELECT randomblob(16), c.sandbox_lineage_id, sr.id, c.sandbox_lineage_id || CAST(s.id AS BLOB), 'pending' FROM sandbox_local_control c JOIN sandbox s ON s.id = c.sandbox_id JOIN supervisor_run sr ON sr.sandbox_lineage_id = c.sandbox_lineage_id WHERE c.sandbox_lineage_id = ? AND c.preferred_control_mode = 'supervised' AND s.ephemeral = 1 AND sr.terminal_at IS NOT NULL ORDER BY sr.id DESC LIMIT 1",
                            vec![claimed.sandbox_lineage_id.0.to_vec().into()],
                        )).await?;
                    }
                    if terminate_run
                        && matches!(operation_kind.as_str(), "sandbox.stop" | "sandbox.drain" | "sandbox.kill")
                        && transaction.query_one_raw(statement(
                            "SELECT 1 AS present FROM sandbox WHERE name = ?",
                            vec![sandbox_name.clone().into()],
                        )).await?.is_none()
                    {
                        // Ephemeral runtimes delete their exact sandbox row during exit cleanup.
                        // Convert that proven absence into the same lineage fence as explicit
                        // removal so the supervisor does not retain a phantom stopped resource.
                        transaction.execute_raw(statement(
                            "INSERT OR REPLACE INTO supervisor_deletion_tombstone (sandbox_lineage_id, final_operation_id, request_replay_digest, final_catalog_revision, retain_until) VALUES (?, ?, ?, ?, datetime('now', '+30 days'))",
                            vec![claimed.sandbox_lineage_id.0.to_vec().into(), operation_id.0.to_vec().into(), operation_fingerprint.clone().into(), revision.into()],
                        )).await?;
                        transaction.execute_raw(statement(
                            "DELETE FROM sandbox_local_control WHERE sandbox_lineage_id = ?",
                            vec![claimed.sandbox_lineage_id.0.to_vec().into()],
                        )).await?;
                    }
                    if lifecycle == "succeeded" && operation_kind == "sandbox.remove" {
                        // The tombstone fences stale lineage references while releasing the
                        // human-readable name for an ordinary future create.
                        transaction.execute_raw(statement(
                            "INSERT OR REPLACE INTO supervisor_deletion_tombstone (sandbox_lineage_id, final_operation_id, request_replay_digest, final_catalog_revision, retain_until) VALUES (?, ?, ?, ?, datetime('now', '+30 days'))",
                            vec![claimed.sandbox_lineage_id.0.to_vec().into(), operation_id.0.to_vec().into(), operation_fingerprint.into(), revision.into()],
                        )).await?;
                        transaction.execute_raw(statement(
                            "DELETE FROM sandbox_local_control WHERE sandbox_lineage_id = ?",
                            vec![claimed.sandbox_lineage_id.0.to_vec().into()],
                        )).await?;
                    }
                    let row = query_operation(&transaction, operation_id).await?.ok_or(SupervisorServiceError::OperationNotFound)?;
                    let record = operation_record(&row, revision)?;
                    let body = wire::encode(&record).map_err(|_| SupervisorServiceError::InvalidRequest("operation event could not be encoded".into()))?;
                    transaction.execute_raw(statement(
                        "INSERT INTO supervisor_catalog_event (catalog_revision, event_kind, sandbox_lineage_id, operation_id, body) VALUES (?, ?, ?, ?, ?)",
                        vec![revision.into(), format!("operation.{lifecycle}").into(), record.sandbox_lineage_id.map(|value| value.0.to_vec()).into(), operation_id.0.to_vec().into(), body.into()],
                    )).await?;
                    prune_catalog_events(&transaction).await?;
                    Ok((transaction, record))
                }
            })
            .await
    }

    async fn sandbox_by_lineage(
        &self,
        lineage_id: SandboxLineageId,
        catalog_revision: u64,
    ) -> SupervisorServiceResult<Option<SandboxRecord>> {
        let row = self
            .read
            .query_one_raw(statement(
                "SELECT c.sandbox_lineage_id, c.sandbox_name, c.preferred_control_mode, c.desired_lifecycle, c.observed_lifecycle, c.intent_revision, c.desired_config_generation, c.isolation_profile, c.jail_limits_requested, (SELECT r.jail_limits_applied FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS jail_limits_applied, (SELECT r.runtime_boot_id FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS runtime_boot_id, (SELECT r.agent_endpoint FROM supervisor_run r WHERE r.sandbox_lineage_id = c.sandbox_lineage_id AND r.terminal_at IS NULL ORDER BY r.id DESC LIMIT 1) AS agent_endpoint, (SELECT o.operation_id FROM supervisor_operation o WHERE o.sandbox_lineage_id = c.sandbox_lineage_id AND o.lifecycle IN ('pending', 'running', 'blocked', 'recovering') ORDER BY o.created_at, o.rowid LIMIT 1) AS active_operation_id, (SELECT COALESCE(o.blocker, o.terminal_result_or_error) FROM supervisor_operation o WHERE o.sandbox_lineage_id = c.sandbox_lineage_id AND (o.blocker IS NOT NULL OR (o.lifecycle = 'failed' AND o.terminal_result_or_error IS NOT NULL)) ORDER BY o.updated_at DESC, o.rowid DESC LIMIT 1) AS recovery_error FROM sandbox_local_control c WHERE c.sandbox_lineage_id = ?",
                vec![lineage_id.0.to_vec().into()],
            ))
            .await?;
        row.map(|row| sandbox_record(&row, catalog_revision))
            .transpose()
    }

    async fn operation_optional(
        &self,
        operation_id: OperationId,
        catalog_revision: u64,
    ) -> SupervisorServiceResult<Option<OperationRecord>> {
        let row = query_operation(&self.read, operation_id).await?;
        row.map(|row| operation_record(&row, catalog_revision))
            .transpose()
    }

    fn encode_cursor(&self, revision: u64, rowid: i64) -> Vec<u8> {
        let mut cursor = Vec::with_capacity(32);
        cursor.extend_from_slice(&revision.to_be_bytes());
        cursor.extend_from_slice(&rowid.to_be_bytes());
        let mac = blake3::keyed_hash(&self.cursor_key, &cursor);
        cursor.extend_from_slice(&mac.as_bytes()[..16]);
        cursor
    }

    fn decode_cursor(&self, cursor: &[u8]) -> SupervisorServiceResult<(u64, i64)> {
        if cursor.len() != 32 {
            return Err(SupervisorServiceError::InvalidRequest(
                "sandbox list cursor is invalid".into(),
            ));
        }
        let expected = blake3::keyed_hash(&self.cursor_key, &cursor[..16]);
        if expected.as_bytes()[..16] != cursor[16..] {
            return Err(SupervisorServiceError::InvalidRequest(
                "sandbox list cursor is invalid".into(),
            ));
        }
        let revision = u64::from_be_bytes(cursor[..8].try_into().expect("checked cursor length"));
        let rowid = i64::from_be_bytes(cursor[8..16].try_into().expect("checked cursor length"));
        Ok((revision, rowid))
    }

    /// Return the current catalog revision.
    pub async fn catalog_revision(&self) -> SupervisorServiceResult<u64> {
        scalar_u64(
            &self.read,
            "SELECT catalog_revision AS value FROM supervisor_catalog WHERE singleton = 1",
        )
        .await
    }

    /// Return the oldest retained catalog event revision.
    pub async fn oldest_catalog_revision(&self) -> SupervisorServiceResult<u64> {
        scalar_u64(
            &self.read,
            "SELECT oldest_catalog_revision AS value FROM supervisor_catalog WHERE singleton = 1",
        )
        .await
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn request_fingerprint(kind: &str, exact_payload: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"microsandbox-supervisor-intent-v1\0");
    // The dotted kind is part of the semantic type. Without it, structurally identical records
    // from two request families could reuse one global request identity without conflicting.
    hasher.update(kind.as_bytes());
    hasher.update([0]);
    hasher.update(exact_payload);
    hasher.finalize().to_vec()
}

fn accepted_operation(
    request_id: SupervisorRequestId,
    lineage_id: SandboxLineageId,
    intent_revision: u64,
    catalog_revision: u64,
    blocked_on_inputs: bool,
) -> OperationAccepted {
    OperationAccepted {
        operation_id: new_operation_id(),
        supervisor_request_id: request_id,
        sandbox_lineage_id: lineage_id,
        intent_revision,
        catalog_revision,
        lifecycle: if blocked_on_inputs {
            OperationLifecycle::Blocked
        } else {
            OperationLifecycle::Pending
        },
        current_phase: if blocked_on_inputs {
            "waiting_for_transient_input".into()
        } else {
            "accepted".into()
        },
        already_terminal: false,
    }
}

async fn replayed_acceptance(
    transaction: &impl ConnectionTrait,
    request_id: SupervisorRequestId,
    fingerprint: &[u8],
) -> SupervisorServiceResult<Option<AcceptedMutation>> {
    let row = transaction
        .query_one_raw(statement(
            "SELECT request_fingerprint, response_disposition, response_body_or_error FROM supervisor_request_replay WHERE supervisor_request_id = ?",
            vec![request_id.0.to_vec().into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let recorded: Vec<u8> = row.try_get("", "request_fingerprint")?;
    if recorded != fingerprint {
        return Err(SupervisorServiceError::Conflict(
            "supervisor_request_id was already used for a different intent".into(),
        ));
    }
    let response: Vec<u8> = row.try_get("", "response_body_or_error")?;
    if row.try_get::<String>("", "response_disposition")? == "rejected" {
        return Err(SupervisorServiceError::RetainedRejection(decode_stored(
            &response,
            "request rejection",
        )?));
    }
    let operation = wire::decode_record(&response).map_err(|_| {
        SupervisorServiceError::InvalidRequest("stored replay response is invalid".into())
    })?;
    Ok(Some(AcceptedMutation {
        operation,
        replayed: true,
    }))
}

async fn assert_catalog_revision(
    transaction: &DatabaseTransaction,
    expected: Option<u64>,
) -> SupervisorServiceResult<()> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let row = transaction
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT catalog_revision FROM supervisor_catalog WHERE singleton = 1",
        ))
        .await?
        .ok_or_else(|| {
            SupervisorServiceError::InvalidRequest("supervisor catalog metadata is missing".into())
        })?;
    let current = row.try_get::<i64>("", "catalog_revision")? as u64;
    if current != expected {
        return Err(SupervisorServiceError::Conflict(format!(
            "expected catalog revision {expected}, current revision is {current}"
        )));
    }
    Ok(())
}

async fn next_catalog_revision(transaction: &DatabaseTransaction) -> SupervisorServiceResult<u64> {
    transaction
        .execute_unprepared("UPDATE supervisor_catalog SET catalog_revision = catalog_revision + 1, updated_at = CURRENT_TIMESTAMP WHERE singleton = 1")
        .await?;
    let row = transaction
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT catalog_revision FROM supervisor_catalog WHERE singleton = 1",
        ))
        .await?
        .ok_or_else(|| {
            SupervisorServiceError::InvalidRequest("supervisor catalog metadata is missing".into())
        })?;
    Ok(row.try_get::<i64>("", "catalog_revision")? as u64)
}

async fn current_catalog_revision(
    connection: &impl ConnectionTrait,
) -> SupervisorServiceResult<u64> {
    let row = connection
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT catalog_revision FROM supervisor_catalog WHERE singleton = 1",
        ))
        .await?
        .ok_or_else(|| {
            SupervisorServiceError::InvalidRequest("supervisor catalog metadata is missing".into())
        })?;
    Ok(row.try_get::<i64>("", "catalog_revision")? as u64)
}

async fn query_operation(
    connection: &impl ConnectionTrait,
    operation_id: OperationId,
) -> SupervisorServiceResult<Option<sea_orm::QueryResult>> {
    Ok(connection
        .query_one_raw(statement(
            "SELECT operation_id, origin_supervisor_request_id, kind, sandbox_lineage_id, intent_revision, lifecycle, phase, progress_revision, structured_progress, blocker, terminal_result_or_error FROM supervisor_operation WHERE operation_id = ?",
            vec![operation_id.0.to_vec().into()],
        ))
        .await?)
}

async fn check_disk_document(
    proof: &crate::isolation::DiskPolicy,
    doc: &VersionedDocument,
    name: &str,
    restore: bool,
) -> SupervisorServiceResult<()> {
    let config = microsandbox::supervisor_construction_config(doc, restore).map_err(|_| {
        SupervisorServiceError::InvalidJailLimits(
            "cannot verify sandbox storage configuration".into(),
        )
    })?;
    proof
        .jail
        .check_disk_layout(config, name, proof.request)
        .await
        .map_err(|e| SupervisorServiceError::InvalidJailLimits(e.to_string()))
}

async fn check_disk_record(
    proof: &crate::isolation::DiskPolicy,
    tx: &DatabaseTransaction,
    name: &str,
) -> SupervisorServiceResult<()> {
    let row = tx
        .query_one_raw(statement(
            "SELECT config, active_config FROM sandbox WHERE name = ?",
            vec![name.to_owned().into()],
        ))
        .await?
        .ok_or_else(|| {
            SupervisorServiceError::InvalidJailLimits(
                "no stored sandbox layout for disk limits".into(),
            )
        })?;
    for raw in [
        Some(row.try_get::<String>("", "config")?),
        row.try_get::<Option<String>>("", "active_config")?,
    ]
    .into_iter()
    .flatten()
    {
        let config = serde_json::from_str(&raw).map_err(|_| {
            SupervisorServiceError::InvalidJailLimits("cannot verify stored disk layout".into())
        })?;
        proof
            .jail
            .check_disk_layout(config, name, proof.request)
            .await
            .map_err(|e| SupervisorServiceError::InvalidJailLimits(e.to_string()))?;
    }
    Ok(())
}

async fn resolve_sandbox(
    transaction: &DatabaseTransaction,
    locator: &SandboxLocator,
) -> SupervisorServiceResult<ResolvedSandbox> {
    let query = match locator {
        SandboxLocator::Lineage { lineage_id } => statement(
            "SELECT sandbox_lineage_id, sandbox_name, intent_revision, isolation_profile, jail_limits_requested FROM sandbox_local_control WHERE sandbox_lineage_id = ? AND preferred_control_mode = 'supervised'",
            vec![lineage_id.0.to_vec().into()],
        ),
        SandboxLocator::Name { name } => statement(
            "SELECT sandbox_lineage_id, sandbox_name, intent_revision, isolation_profile, jail_limits_requested FROM sandbox_local_control WHERE sandbox_name = ? AND preferred_control_mode = 'supervised'",
            vec![name.clone().into()],
        ),
    };
    let row = transaction
        .query_one_raw(query)
        .await?
        .ok_or(SupervisorServiceError::SandboxNotFound)?;
    Ok(ResolvedSandbox {
        jail_limits: decode_optional(row.try_get("", "jail_limits_requested")?, "jail limits")?
            .unwrap_or_default(),
        lineage_id: fixed_16(row.try_get("", "sandbox_lineage_id")?)?,
        sandbox_name: row.try_get("", "sandbox_name")?,
        intent_revision: row.try_get::<i64>("", "intent_revision")? as u64,
        isolation_profile: row.try_get("", "isolation_profile")?,
    })
}

async fn assert_lineage_available(
    transaction: &DatabaseTransaction,
    lineage_id: SandboxLineageId,
    name: &str,
) -> SupervisorServiceResult<()> {
    let exists = transaction
        .query_one_raw(statement(
            "SELECT 1 AS present FROM sandbox_local_control WHERE sandbox_lineage_id = ? OR sandbox_name = ? LIMIT 1",
            vec![lineage_id.0.to_vec().into(), name.to_owned().into()],
        ))
        .await?;
    if exists.is_some() {
        return Err(SupervisorServiceError::Conflict(
            "sandbox lineage or name already exists".into(),
        ));
    }
    Ok(())
}

async fn prepare_create_admission(
    transaction: &DatabaseTransaction,
    lineage_id: SandboxLineageId,
    name: &str,
    replace_existing: bool,
) -> SupervisorServiceResult<Option<ReplacementTarget>> {
    let lineage_exists = transaction
        .query_one_raw(statement(
            "SELECT 1 AS present FROM sandbox_local_control WHERE sandbox_lineage_id = ? UNION ALL SELECT 1 AS present FROM supervisor_deletion_tombstone WHERE sandbox_lineage_id = ? LIMIT 1",
            vec![lineage_id.0.to_vec().into(), lineage_id.0.to_vec().into()],
        ))
        .await?;
    if lineage_exists.is_some() {
        return Err(SupervisorServiceError::Conflict(
            "sandbox lineage already exists or is tombstoned".into(),
        ));
    }
    let existing = transaction
        .query_one_raw(statement(
            "SELECT sandbox_lineage_id, sandbox_id FROM sandbox_local_control WHERE sandbox_name = ?",
            vec![name.to_owned().into()],
        ))
        .await?;
    let Some(existing) = existing else {
        return Ok(None);
    };
    if !replace_existing {
        return Err(SupervisorServiceError::Conflict(
            "sandbox name already exists".into(),
        ));
    }
    let active = transaction
        .query_one_raw(statement(
            "SELECT 1 AS present FROM supervisor_operation WHERE sandbox_name = ? AND lifecycle IN ('pending', 'running', 'blocked', 'recovering') LIMIT 1",
            vec![name.to_owned().into()],
        ))
        .await?;
    if active.is_some() {
        return Err(SupervisorServiceError::Conflict(
            "sandbox has non-terminal supervised work and cannot be replaced".into(),
        ));
    }
    Ok(Some(ReplacementTarget {
        lineage_id: fixed_16(existing.try_get("", "sandbox_lineage_id")?)?,
        sandbox_id: existing.try_get("", "sandbox_id")?,
    }))
}

async fn persist_replacement(
    transaction: &DatabaseTransaction,
    operation_id: OperationId,
    replaced: &ReplacementTarget,
    new_isolation_profile: &str,
    requested: &microsandbox_protocol::supervisor::JailLimitRequest,
) -> SupervisorServiceResult<()> {
    transaction
        .execute_raw(statement(
            "INSERT INTO supervisor_replacement (operation_id, replaced_lineage_id, replaced_sandbox_id, new_isolation_profile, jail_limits_requested) VALUES (?, ?, ?, ?, ?)",
            vec![
                operation_id.0.to_vec().into(),
                replaced.lineage_id.0.to_vec().into(),
                replaced.sandbox_id.into(),
                new_isolation_profile.into(),
                encode_jail_request(requested)?.into(),
            ],
        ))
        .await?;
    Ok(())
}

fn supported_construction_schema(schema_generation: u32) -> bool {
    schema_generation == 1 || (cfg!(feature = "net") && schema_generation == 2)
}

fn validate_create_input_requirements(
    requirements: &[InputRequirement],
    document: &microsandbox_protocol::supervisor::VersionedDocument,
    restoring: bool,
) -> bool {
    let mut has_inline_secret = false;
    let mut registry_auth_count = 0usize;
    for requirement in requirements {
        match requirement {
            InputRequirement::RegistryAuth { slot_id, .. } => {
                registry_auth_count += 1;
                if registry_auth_count > 1 || slot_id.0 != 1 {
                    return false;
                }
            }
            InputRequirement::InlineSecret { slot_id } => {
                if slot_id.0 < 2 {
                    return false;
                }
                has_inline_secret = true;
            }
        }
    }
    if !has_inline_secret {
        return true;
    }
    let Ok(config) = microsandbox::supervisor_construction_config(document, restoring) else {
        return false;
    };
    let vars = microsandbox::collect_supervised_env_secret_vars(&config);
    requirements.iter().all(|requirement| match requirement {
        InputRequirement::RegistryAuth { .. } => true,
        InputRequirement::InlineSecret { slot_id } => {
            slot_id.0 >= 2 && ((slot_id.0 - 2) as usize) < vars.len()
        }
    })
}

async fn persist_acceptance(
    transaction: &DatabaseTransaction,
    kind: &str,
    exact_payload: &[u8],
    fingerprint: &[u8],
    accepted: &OperationAccepted,
    sandbox_name: &str,
    input_requirements: &[InputRequirement],
) -> SupervisorServiceResult<()> {
    let operation_id = accepted.operation_id.0.to_vec();
    let request_id = accepted.supervisor_request_id.0.to_vec();
    let lineage_id = accepted.sandbox_lineage_id.0.to_vec();
    let response = wire::encode(accepted).map_err(|_| {
        SupervisorServiceError::InvalidRequest("operation acceptance could not be encoded".into())
    })?;
    let lifecycle = match accepted.lifecycle {
        OperationLifecycle::Blocked => "blocked",
        OperationLifecycle::Pending => "pending",
        _ => {
            return Err(SupervisorServiceError::InvalidRequest(
                "new operation has an invalid initial lifecycle".into(),
            ));
        }
    };
    transaction.execute_raw(statement(
        "INSERT INTO supervisor_operation (operation_id, origin_supervisor_request_id, origin_request_fingerprint, sandbox_lineage_id, sandbox_name, intent_revision, kind, canonical_intent, lifecycle, phase) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![operation_id.clone().into(), request_id.clone().into(), fingerprint.to_vec().into(), lineage_id.clone().into(), sandbox_name.into(), accepted.intent_revision.into(), kind.into(), exact_payload.to_vec().into(), lifecycle.into(), accepted.current_phase.clone().into()],
    )).await?;
    for requirement in input_requirements {
        let constraints = wire::encode(requirement).map_err(|_| {
            SupervisorServiceError::InvalidRequest(
                "transient input requirement could not be encoded".into(),
            )
        })?;
        transaction.execute_raw(statement(
            "INSERT INTO supervisor_input_requirement (operation_id, input_slot_id, kind, non_secret_constraints) VALUES (?, ?, ?, ?)",
            vec![operation_id.clone().into(), i64::from(requirement.slot_id().0).into(), requirement.kind().into(), constraints.into()],
        )).await?;
    }
    transaction.execute_raw(statement(
        "INSERT INTO supervisor_request_replay (supervisor_request_id, request_fingerprint, request_kind, operation_id, response_disposition, response_body_or_error, catalog_revision) VALUES (?, ?, ?, ?, 'accepted', ?, ?)",
        vec![request_id.into(), fingerprint.to_vec().into(), kind.into(), operation_id.clone().into(), response.into(), accepted.catalog_revision.into()],
    )).await?;
    transaction.execute_raw(statement(
        "INSERT INTO supervisor_catalog_event (catalog_revision, event_kind, sandbox_lineage_id, operation_id, body) VALUES (?, ?, ?, ?, ?)",
        vec![accepted.catalog_revision.into(), format!("{kind}.accepted").into(), lineage_id.into(), operation_id.into(), wire::encode(accepted).map_err(|_| SupervisorServiceError::InvalidRequest("catalog event could not be encoded".into()))?.into()],
    )).await?;
    prune_catalog_events(transaction).await?;
    Ok(())
}

async fn prune_catalog_events(transaction: &DatabaseTransaction) -> SupervisorServiceResult<()> {
    let rows = transaction
        .query_all_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT catalog_revision, length(body) + length(event_kind) + COALESCE(length(sandbox_lineage_id), 0) + COALESCE(length(operation_id), 0) + 32 AS retained_bytes FROM supervisor_catalog_event ORDER BY catalog_revision DESC",
        ))
        .await?;
    let mut retained_bytes = 0_usize;
    let mut cutoff = None;
    for (retained_events, row) in rows.into_iter().enumerate() {
        let revision = row.try_get::<i64>("", "catalog_revision")?;
        let bytes = usize::try_from(row.try_get::<i64>("", "retained_bytes")?).map_err(|_| {
            SupervisorServiceError::InvalidRequest("invalid catalog event size".into())
        })?;
        if retained_events >= MAX_RETAINED_CATALOG_EVENTS
            || (retained_events > 0
                && retained_bytes.saturating_add(bytes) > MAX_RETAINED_CATALOG_BYTES)
        {
            cutoff = Some(revision);
            break;
        }
        retained_bytes = retained_bytes.saturating_add(bytes);
    }
    let Some(cutoff) = cutoff else {
        return Ok(());
    };
    transaction
        .execute_raw(statement(
            "DELETE FROM supervisor_catalog_event WHERE catalog_revision <= ?",
            vec![cutoff.into()],
        ))
        .await?;
    transaction
        .execute_raw(statement(
            "UPDATE supervisor_catalog SET oldest_catalog_revision = MAX(oldest_catalog_revision, ?), updated_at = CURRENT_TIMESTAMP WHERE singleton = 1",
            vec![cutoff.into()],
        ))
        .await?;
    Ok(())
}

fn sandbox_record(
    row: &sea_orm::QueryResult,
    catalog_revision: u64,
) -> SupervisorServiceResult<SandboxRecord> {
    let control_mode = match row
        .try_get::<String>("", "preferred_control_mode")?
        .as_str()
    {
        "direct" => LocalControlMode::Direct,
        "supervised" => LocalControlMode::Supervised,
        _ => {
            return Err(SupervisorServiceError::InvalidRequest(
                "stored sandbox control mode is invalid".into(),
            ));
        }
    };
    let desired_state = match row.try_get::<String>("", "desired_lifecycle")?.as_str() {
        "running" => DesiredSandboxState::Running,
        "stopped" => DesiredSandboxState::Stopped,
        "absent" => DesiredSandboxState::Absent,
        _ => {
            return Err(SupervisorServiceError::InvalidRequest(
                "stored desired lifecycle is invalid".into(),
            ));
        }
    };
    let observed_state = match row.try_get::<String>("", "observed_lifecycle")?.as_str() {
        "absent" => ObservedSandboxState::Absent,
        "creating" => ObservedSandboxState::Creating,
        "starting" => ObservedSandboxState::Starting,
        "running" => ObservedSandboxState::Running,
        "paused" => ObservedSandboxState::Paused,
        "stopping" => ObservedSandboxState::Stopping,
        "stopped" => ObservedSandboxState::Stopped,
        "recovering" => ObservedSandboxState::Recovering,
        "failed" => ObservedSandboxState::Failed,
        "uncertain" => ObservedSandboxState::Uncertain,
        "removing" => ObservedSandboxState::Removing,
        _ => {
            return Err(SupervisorServiceError::InvalidRequest(
                "stored observed lifecycle is invalid".into(),
            ));
        }
    };
    let runtime_boot_id = row
        .try_get::<Option<Vec<u8>>>("", "runtime_boot_id")?
        .map(fixed_runtime_boot_id)
        .transpose()?;
    let agent_endpoint = row.try_get::<Option<String>>("", "agent_endpoint")?;
    let endpoints = agent_endpoint.map(|agent| RuntimeEndpoints {
        agent,
        metrics: None,
        logs: None,
    });
    Ok(SandboxRecord {
        lineage_id: fixed_16(row.try_get("", "sandbox_lineage_id")?)?,
        name: row.try_get("", "sandbox_name")?,
        control_mode,
        desired_state,
        observed_state,
        intent_revision: row.try_get::<i64>("", "intent_revision")? as u64,
        desired_config_generation: row.try_get::<i64>("", "desired_config_generation")? as u64,
        runtime_boot_id,
        endpoints,
        isolation_profile: row.try_get("", "isolation_profile")?,
        jail_limits_requested: decode_optional(
            row.try_get("", "jail_limits_requested")?,
            "requested jail limits",
        )?
        .unwrap_or_default(),
        jail_limits_applied: decode_optional(
            row.try_get("", "jail_limits_applied")?,
            "applied jail limits",
        )?,
        active_operation_id: row
            .try_get::<Option<Vec<u8>>>("", "active_operation_id")?
            .map(fixed_operation_id)
            .transpose()?,
        recovery_error: decode_optional(row.try_get("", "recovery_error")?, "recovery error")?,
        catalog_revision,
    })
}

fn fixed_runtime_boot_id(bytes: Vec<u8>) -> SupervisorServiceResult<RuntimeBootId> {
    bytes.try_into().map(RuntimeBootId).map_err(|_| {
        SupervisorServiceError::InvalidRequest("stored runtime boot id is invalid".into())
    })
}

fn operation_record(
    row: &sea_orm::QueryResult,
    catalog_revision: u64,
) -> SupervisorServiceResult<OperationRecord> {
    let lifecycle = match row.try_get::<String>("", "lifecycle")?.as_str() {
        "pending" => OperationLifecycle::Pending,
        "running" => OperationLifecycle::Running,
        "blocked" => OperationLifecycle::Blocked,
        "recovering" => OperationLifecycle::Recovering,
        "succeeded" => OperationLifecycle::Succeeded,
        "failed" => OperationLifecycle::Failed,
        "canceled" => OperationLifecycle::Canceled,
        "superseded" => OperationLifecycle::Superseded,
        _ => {
            return Err(SupervisorServiceError::InvalidRequest(
                "stored operation lifecycle is invalid".into(),
            ));
        }
    };
    let progress = decode_optional(
        row.try_get("", "structured_progress")?,
        "operation progress",
    )?;
    let blocker = decode_optional(row.try_get("", "blocker")?, "operation blocker")?;
    let terminal: Option<Vec<u8>> = row.try_get("", "terminal_result_or_error")?;
    let (result, terminal_error) = match (lifecycle, terminal) {
        (OperationLifecycle::Succeeded, Some(bytes)) => {
            (Some(decode_stored(&bytes, "operation result")?), None)
        }
        (OperationLifecycle::Failed, Some(bytes)) => {
            (None, Some(decode_stored(&bytes, "operation error")?))
        }
        _ => (None, None),
    };
    let phase: String = row.try_get("", "phase")?;
    let kind: String = row.try_get("", "kind")?;
    let cancellable_pre_issue = matches!(kind.as_str(), "sandbox.create" | "snapshot.restore");
    let safe_actions = match lifecycle {
        OperationLifecycle::Blocked
            if phase == "waiting_for_transient_input" && cancellable_pre_issue =>
        {
            vec![OperationAction::Cancel, OperationAction::ResubmitInputs]
        }
        OperationLifecycle::Blocked if phase == "waiting_for_transient_input" => {
            vec![OperationAction::ResubmitInputs]
        }
        OperationLifecycle::Pending | OperationLifecycle::Blocked if cancellable_pre_issue => {
            vec![OperationAction::Cancel]
        }
        OperationLifecycle::Failed => vec![OperationAction::Inspect],
        OperationLifecycle::Recovering => vec![OperationAction::Inspect],
        OperationLifecycle::Pending | OperationLifecycle::Blocked => Vec::new(),
        OperationLifecycle::Running
        | OperationLifecycle::Succeeded
        | OperationLifecycle::Canceled
        | OperationLifecycle::Superseded => Vec::new(),
    };
    Ok(OperationRecord {
        operation_id: fixed_operation_id(row.try_get("", "operation_id")?)?,
        origin_supervisor_request_id: fixed_request_id(
            row.try_get("", "origin_supervisor_request_id")?,
        )?,
        kind,
        sandbox_lineage_id: row
            .try_get::<Option<Vec<u8>>>("", "sandbox_lineage_id")?
            .map(fixed_16)
            .transpose()?,
        intent_revision: row
            .try_get::<Option<i64>>("", "intent_revision")?
            .map(|value| value as u64),
        lifecycle,
        current_phase: phase,
        progress_revision: row.try_get::<i64>("", "progress_revision")? as u64,
        progress,
        error: terminal_error.or(blocker),
        result,
        safe_actions,
        catalog_revision,
    })
}

fn encode_jail_request(
    request: &microsandbox_protocol::supervisor::JailLimitRequest,
) -> SupervisorServiceResult<Option<Vec<u8>>> {
    if request.is_empty() {
        return Ok(None);
    }
    wire::encode(request)
        .map(Some)
        .map_err(|_| SupervisorServiceError::InvalidRequest("could not encode jail limits".into()))
}

fn decode_optional<T: serde::de::DeserializeOwned>(
    bytes: Option<Vec<u8>>,
    label: &str,
) -> SupervisorServiceResult<Option<T>> {
    bytes.map(|bytes| decode_stored(&bytes, label)).transpose()
}

fn decode_stored<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    label: &str,
) -> SupervisorServiceResult<T> {
    wire::decode_record(bytes)
        .map_err(|_| SupervisorServiceError::InvalidRequest(format!("stored {label} is invalid")))
}

fn fixed_16(bytes: Vec<u8>) -> SupervisorServiceResult<SandboxLineageId> {
    let bytes = bytes.try_into().map_err(|_| {
        SupervisorServiceError::InvalidRequest("stored lineage identity has invalid length".into())
    })?;
    Ok(SandboxLineageId(bytes))
}

fn fixed_operation_id(bytes: Vec<u8>) -> SupervisorServiceResult<OperationId> {
    let bytes = bytes.try_into().map_err(|_| {
        SupervisorServiceError::InvalidRequest(
            "stored operation identity has invalid length".into(),
        )
    })?;
    Ok(OperationId(bytes))
}

fn fixed_request_id(bytes: Vec<u8>) -> SupervisorServiceResult<SupervisorRequestId> {
    let bytes = bytes.try_into().map_err(|_| {
        SupervisorServiceError::InvalidRequest("stored request identity has invalid length".into())
    })?;
    Ok(SupervisorRequestId(bytes))
}

fn statement(sql: &str, values: Vec<sea_orm::Value>) -> Statement {
    Statement::from_sql_and_values(DatabaseBackend::Sqlite, sql, values)
}

async fn scalar_u64(connection: &impl ConnectionTrait, sql: &str) -> SupervisorServiceResult<u64> {
    let row = connection
        .query_one_raw(Statement::from_string(DatabaseBackend::Sqlite, sql))
        .await?
        .ok_or_else(|| {
            SupervisorServiceError::InvalidRequest("catalog scalar query returned no row".into())
        })?;
    Ok(row.try_get::<i64>("", "value")? as u64)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[path = "store/snapshot_receipts.rs"]
mod snapshot_receipts;

#[cfg(test)]
#[path = "store/isolation_tests.rs"]
mod isolation_tests;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use microsandbox_migration::{Migrator, MigratorTrait};
    use microsandbox_protocol::supervisor::{
        InputDeliveryId, InputSlotId, OperationSelector, SensitiveRegistryAuth,
        SupervisorRequestId, TransientInput, TransientInputDelivery, VersionedDocument,
    };
    use zeroize::Zeroizing;

    async fn store() -> SupervisorStore {
        let directory = crate::test_home::private_home().keep();
        let path = directory.join("msb.db");
        let pools = DbPools::open(&path, 2, Duration::from_secs(5), Duration::from_secs(5))
            .await
            .unwrap();
        Migrator::up(pools.write().inner(), None).await.unwrap();
        SupervisorStore::from_pools(&pools)
    }

    fn request_id(last: u8) -> SupervisorRequestId {
        SupervisorRequestId([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, last])
    }

    fn durable<T>(mutation: Mutation<T>) -> DurableMutation<T> {
        DurableMutation {
            mutation,
            input_requirements: Vec::new(),
        }
    }

    fn success_result() -> ExecutedEffect {
        ExecutedEffect {
            result: VersionedDocument {
                schema_generation: 1,
                cbor: wire::encode(&microsandbox_protocol::supervisor::Empty {}).unwrap(),
            },
            runtime: None,
            child_runtimes: Vec::new(),
        }
    }

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty()
            && haystack
                .windows(needle.len())
                .any(|window| window == needle)
    }

    #[tokio::test]
    async fn supervisor_stop_acceptance_is_durable_and_exactly_replayable() {
        let store = store().await;
        let request = StopSupervisorIntent {
            supervisor_request_id: request_id(30),
        };
        let payload = wire::encode(&request).unwrap();
        let expected = StopSupervisorResult {
            accepted: true,
            obligations: SupervisorObligations::default(),
        };

        assert!(
            store
                .replayed_supervisor_stop(&request, &payload)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .accept_supervisor_stop(&request, &payload, &expected)
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            store
                .replayed_supervisor_stop(&request, &payload)
                .await
                .unwrap(),
            Some(expected)
        );
        assert_eq!(
            store
                .accept_supervisor_stop(&request, &payload, &expected)
                .await
                .unwrap(),
            expected
        );

        let disposition = store
            .request_disposition(request.supervisor_request_id)
            .await
            .unwrap();
        assert_eq!(disposition.request_kind, "supervisor.stop");
        assert!(disposition.operation_id.is_none());
        let response = disposition.response.expect("stop retains a typed response");
        assert_eq!(response.schema_generation, 1);
        assert_eq!(
            wire::decode_record::<StopSupervisorResult>(&response.cbor).unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn create_acceptance_is_atomic_and_exactly_replayable() {
        let store = store().await;
        let mutation = Mutation {
            supervisor_request_id: request_id(1),
            expected_catalog_revision: Some(0),
            intent: CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([7; 16]),
                name: "demo".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        let durable = durable(mutation);
        let first = store.accept_create(&durable).await.unwrap();
        let replay = store.accept_create(&durable).await.unwrap();
        assert!(!first.replayed);
        assert!(replay.replayed);
        assert_eq!(first.operation, replay.operation);
        assert_eq!(store.catalog_revision().await.unwrap(), 1);
        let record = store
            .inspect(&SandboxLocator::Name {
                name: "demo".into(),
            })
            .await
            .unwrap();
        assert_eq!(record.control_mode, LocalControlMode::Supervised);
        assert_eq!(
            record.active_operation_id,
            Some(first.operation.operation_id)
        );
        assert!(record.recovery_error.is_none());
    }

    #[tokio::test]
    async fn failed_unmaterialized_create_releases_its_name_but_retains_operation_history() {
        let store = store().await;
        let first = store
            .accept_create(&durable(Mutation {
                supervisor_request_id: request_id(71),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: SandboxLineageId([71; 16]),
                    name: "retryable-name".into(),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options:
                        microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                    isolation_profile: "none".into(),
                },
            }))
            .await
            .unwrap()
            .operation;
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        store
            .complete_effect(
                &claimed,
                Err(microsandbox_protocol::supervisor::SupervisorError {
                    code: "image_pull_failed".into(),
                    retry_class: microsandbox_protocol::supervisor::RetryClass::Never,
                    safe_action: microsandbox_protocol::supervisor::SafeAction::None,
                    message: "the image did not materialize".into(),
                    details: Vec::new(),
                }),
            )
            .await
            .unwrap();

        assert_eq!(
            store.operation(first.operation_id).await.unwrap().lifecycle,
            OperationLifecycle::Failed
        );
        assert!(matches!(
            store
                .inspect(&SandboxLocator::Name {
                    name: "retryable-name".into()
                })
                .await,
            Err(SupervisorServiceError::SandboxNotFound)
        ));
        store
            .accept_create(&durable(Mutation {
                supervisor_request_id: request_id(72),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: SandboxLineageId([72; 16]),
                    name: "retryable-name".into(),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options:
                        microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                    isolation_profile: "none".into(),
                },
            }))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn transient_credentials_never_enter_durable_supervisor_records() {
        const USERNAME: &str = "database-canary-user";
        const PASSWORD: &str = "database-canary-password";

        let store = store().await;
        let durable = DurableMutation {
            mutation: Mutation {
                supervisor_request_id: request_id(21),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: SandboxLineageId([21; 16]),
                    name: "private-image".into(),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options:
                        microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                    isolation_profile: "none".into(),
                },
            },
            input_requirements: vec![InputRequirement::RegistryAuth {
                slot_id: InputSlotId(1),
                registry_reference: "registry.example/acme/private:latest".into(),
            }],
        };
        let accepted = store.accept_create(&durable).await.unwrap().operation;
        let leases = crate::TransientInputLeases::default();
        leases
            .attach(
                accepted.operation_id,
                &durable.input_requirements,
                TransientInputDelivery {
                    input_delivery_id: InputDeliveryId([22; 16]),
                    inputs: vec![TransientInput::RegistryAuth {
                        slot_id: InputSlotId(1),
                        auth: SensitiveRegistryAuth {
                            username: Zeroizing::new(USERNAME.into()),
                            password: Zeroizing::new(PASSWORD.into()),
                        },
                    }],
                },
            )
            .await
            .unwrap();

        // Scan every durable protocol payload that admission writes. The lease registry owns the
        // credential bytes exclusively; only the non-secret slot constraint may appear here.
        let rows = store
            .read
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT canonical_intent AS value FROM supervisor_operation UNION ALL SELECT response_body_or_error AS value FROM supervisor_request_replay UNION ALL SELECT body AS value FROM supervisor_catalog_event UNION ALL SELECT non_secret_constraints AS value FROM supervisor_input_requirement",
            ))
            .await
            .unwrap();
        for row in rows {
            let bytes: Vec<u8> = row.try_get("", "value").unwrap();
            assert!(!contains_bytes(&bytes, USERNAME.as_bytes()));
            assert!(!contains_bytes(&bytes, PASSWORD.as_bytes()));
        }
    }

    #[tokio::test]
    async fn replacement_stages_a_new_lineage_and_rolls_back_before_the_destructive_boundary() {
        let store = store().await;
        let old_lineage = SandboxLineageId([31; 16]);
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('replace-me', '{}', 'Stopped', 0); UPDATE sandbox_local_control SET sandbox_lineage_id = X'1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f', preferred_control_mode = 'supervised', desired_lifecycle = 'stopped', observed_lifecycle = 'stopped' WHERE sandbox_name = 'replace-me'",
            )
            .await
            .unwrap();
        let create_options = microsandbox_protocol::supervisor::SandboxCreateOptions {
            replace_existing: true,
            ..Default::default()
        };
        let replacement = Mutation {
            supervisor_request_id: request_id(32),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([32; 16]),
                name: "replace-me".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options,
                isolation_profile: "none".into(),
            },
        };
        let accepted = store
            .accept_create(&durable(replacement))
            .await
            .unwrap()
            .operation;
        let staged = store
            .inspect(&SandboxLocator::Name {
                name: "replace-me".into(),
            })
            .await
            .unwrap();
        assert_eq!(staged.lineage_id, old_lineage);
        assert_eq!(staged.active_operation_id, Some(accepted.operation_id));

        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        store
            .complete_effect(
                &claimed,
                Err(microsandbox_protocol::supervisor::SupervisorError {
                    code: "image_pull_failed".into(),
                    retry_class: microsandbox_protocol::supervisor::RetryClass::Never,
                    safe_action: microsandbox_protocol::supervisor::SafeAction::None,
                    message: "pull failed before replacement".into(),
                    details: Vec::new(),
                }),
            )
            .await
            .unwrap();
        let rolled_back = store
            .inspect(&SandboxLocator::Name {
                name: "replace-me".into(),
            })
            .await
            .unwrap();
        assert_eq!(rolled_back.lineage_id, old_lineage);
        assert_eq!(rolled_back.observed_state, ObservedSandboxState::Stopped);
        let state: String = store
            .read
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT state FROM supervisor_replacement",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "state")
            .unwrap();
        assert_eq!(state, "rolled_back");
    }

    #[tokio::test]
    async fn replacement_publishes_the_new_lineage_only_after_effect_success() {
        let store = store().await;
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('replace-success', '{}', 'Stopped', 0); UPDATE sandbox_local_control SET sandbox_lineage_id = X'29292929292929292929292929292929', preferred_control_mode = 'supervised', desired_lifecycle = 'stopped', observed_lifecycle = 'stopped' WHERE sandbox_name = 'replace-success'",
            )
            .await
            .unwrap();
        let new_lineage = SandboxLineageId([42; 16]);
        let create_options = microsandbox_protocol::supervisor::SandboxCreateOptions {
            replace_existing: true,
            ..Default::default()
        };
        let accepted = store
            .accept_create(&durable(Mutation {
                supervisor_request_id: request_id(42),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: new_lineage,
                    name: "replace-success".into(),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options,
                    isolation_profile: "none".into(),
                },
            }))
            .await
            .unwrap()
            .operation;
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        assert_eq!(claimed.operation_id, accepted.operation_id);
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();

        // Model the direct engine's atomic identity boundary: the old row is deleted and a new
        // same-name row is installed before the successful effect is observed by the supervisor.
        store
            .write
            .execute_unprepared(
                "DELETE FROM sandbox WHERE name = 'replace-success'; INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('replace-success', '{}', 'Running', 0)",
            )
            .await
            .unwrap();
        store
            .complete_effect(&claimed, Ok(success_result()))
            .await
            .unwrap();

        let published = store
            .inspect(&SandboxLocator::Name {
                name: "replace-success".into(),
            })
            .await
            .unwrap();
        assert_eq!(published.lineage_id, new_lineage);
        assert_eq!(published.observed_state, ObservedSandboxState::Running);
        let state: String = store
            .read
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT state FROM supervisor_replacement",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "state")
            .unwrap();
        assert_eq!(state, "committed");
    }

    #[tokio::test]
    async fn issued_replacement_recovery_preserves_the_surviving_previous_identity() {
        let store = store().await;
        let old_lineage = SandboxLineageId([51; 16]);
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('replace-crash', '{}', 'Running', 0); UPDATE sandbox_local_control SET sandbox_lineage_id = X'33333333333333333333333333333333', preferred_control_mode = 'supervised', desired_lifecycle = 'running', observed_lifecycle = 'running' WHERE sandbox_name = 'replace-crash'",
            )
            .await
            .unwrap();
        let create_options = microsandbox_protocol::supervisor::SandboxCreateOptions {
            replace_existing: true,
            ..Default::default()
        };
        let accepted = store
            .accept_create(&durable(Mutation {
                supervisor_request_id: request_id(52),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: SandboxLineageId([52; 16]),
                    name: "replace-crash".into(),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options,
                    isolation_profile: "none".into(),
                },
            }))
            .await
            .unwrap()
            .operation;
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        assert_eq!(claimed.operation_id, accepted.operation_id);
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();

        // A restart can only prove that replacement did not cross its identity boundary when the
        // exact previous database row still owns the name. In that case the old sandbox remains
        // authoritative and the new operation is terminally uncertain rather than replayed.
        store.recover_incomplete_effects().await.unwrap();

        let sandbox = store
            .inspect(&SandboxLocator::Name {
                name: "replace-crash".into(),
            })
            .await
            .unwrap();
        assert_eq!(sandbox.lineage_id, old_lineage);
        assert_eq!(sandbox.observed_state, ObservedSandboxState::Running);
        assert!(sandbox.active_operation_id.is_none());
        let operation = store.operation(accepted.operation_id).await.unwrap();
        assert_eq!(operation.lifecycle, OperationLifecycle::Failed);
        assert_eq!(
            operation.error.as_ref().map(|error| error.code.as_str()),
            Some("effect_outcome_uncertain")
        );
        let state: String = store
            .read
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT state FROM supervisor_replacement",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "state")
            .unwrap();
        assert_eq!(state, "rolled_back");
    }

    #[tokio::test]
    async fn issued_replacement_with_an_execution_receipt_is_recovered_for_finalization() {
        let store = store().await;
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('replace-receipt', '{}', 'Stopped', 0); UPDATE sandbox_local_control SET sandbox_lineage_id = X'35353535353535353535353535353535', preferred_control_mode = 'supervised', desired_lifecycle = 'stopped', observed_lifecycle = 'stopped' WHERE sandbox_name = 'replace-receipt'",
            )
            .await
            .unwrap();
        let new_lineage = SandboxLineageId([54; 16]);
        let create_options = microsandbox_protocol::supervisor::SandboxCreateOptions {
            replace_existing: true,
            ..Default::default()
        };
        let accepted = store
            .accept_create(&durable(Mutation {
                supervisor_request_id: request_id(54),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: new_lineage,
                    name: "replace-receipt".into(),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options,
                    isolation_profile: "none".into(),
                },
            }))
            .await
            .unwrap()
            .operation;
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        let receipt = success_result();
        store
            .record_effect_execution_receipt(&claimed, &receipt)
            .await
            .unwrap();

        // The external replacement completed before the supervisor crashed, but its terminal
        // catalog transaction did not. The durable receipt must win over replacement inference.
        store
            .write
            .execute_unprepared(
                "DELETE FROM sandbox WHERE name = 'replace-receipt'; INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('replace-receipt', '{}', 'Running', 0)",
            )
            .await
            .unwrap();
        store.recover_incomplete_effects().await.unwrap();

        let recovering = store.recovering_effects().await.unwrap();
        assert_eq!(recovering.len(), 1);
        assert_eq!(recovering[0].operation_id, accepted.operation_id);
        assert_eq!(
            store
                .effect_execution_receipt(&recovering[0])
                .await
                .unwrap(),
            Some(receipt.clone())
        );
        store
            .complete_effect(&recovering[0], Ok(receipt))
            .await
            .unwrap();

        let published = store
            .inspect(&SandboxLocator::Name {
                name: "replace-receipt".into(),
            })
            .await
            .unwrap();
        assert_eq!(published.lineage_id, new_lineage);
        assert_eq!(published.observed_state, ObservedSandboxState::Running);
        let state: String = store
            .read
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT state FROM supervisor_replacement",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "state")
            .unwrap();
        assert_eq!(state, "committed");
    }

    #[tokio::test]
    async fn request_identity_reuse_with_different_intent_is_rejected() {
        let store = store().await;
        let mut mutation = Mutation {
            supervisor_request_id: request_id(2),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([8; 16]),
                name: "first".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        store
            .accept_create(&durable(mutation.clone()))
            .await
            .unwrap();
        mutation.intent.name = "second".into();
        assert!(matches!(
            store.accept_create(&durable(mutation)).await,
            Err(SupervisorServiceError::Conflict(_))
        ));
        assert_eq!(store.catalog_revision().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn durable_rejection_is_returned_by_lookup_and_future_replay() {
        let store = store().await;
        let mutation = Mutation {
            supervisor_request_id: request_id(3),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([3; 16]),
                name: "rejected".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        let payload = wire::encode(&durable(mutation.clone())).unwrap();
        let rejection = microsandbox_protocol::supervisor::SupervisorError {
            code: "operation_conflict".into(),
            retry_class: microsandbox_protocol::supervisor::RetryClass::AfterInspect,
            safe_action: microsandbox_protocol::supervisor::SafeAction::Inspect,
            message: "the name is reserved".into(),
            details: Vec::new(),
        };
        store
            .record_rejection(
                "sandbox.create",
                mutation.supervisor_request_id,
                &payload,
                &rejection,
            )
            .await
            .unwrap();

        let disposition = store
            .request_disposition(mutation.supervisor_request_id)
            .await
            .unwrap();
        assert_eq!(disposition.disposition, RequestDispositionKind::Rejected);
        assert_eq!(disposition.error, Some(rejection.clone()));
        assert!(matches!(
            store.accept_create(&durable(mutation)).await,
            Err(SupervisorServiceError::RetainedRejection(error)) if error == rejection
        ));
    }

    #[tokio::test]
    async fn active_runtime_identity_is_projected_and_terminal_exit_is_reconciled() {
        let store = store().await;
        let lineage = SandboxLineageId([9; 16]);
        let create = Mutation {
            supervisor_request_id: request_id(9),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: lineage,
                name: "observed".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        store.accept_create(&durable(create)).await.unwrap();
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('observed', '{}', 'Running', 0); INSERT INTO run (sandbox_id, pid, status) SELECT id, 4321, 'Running' FROM sandbox WHERE name = 'observed'",
            )
            .await
            .unwrap();
        let run_id = scalar_u64(&store.read, "SELECT id AS value FROM run WHERE pid = 4321")
            .await
            .unwrap() as i32;
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        store
            .complete_effect(
                &claimed,
                Ok(ExecutedEffect {
                    result: success_result().result,
                    runtime: Some(ObservedRuntime {
                        run_id,
                        runtime_boot_id: RuntimeBootId([5; 16]),
                        runtime_revision: 7,
                        lifecycle: "running".into(),
                        pid: 4321,
                        agent_endpoint: "/tmp/observed.agent.sock".into(),
                    }),
                    child_runtimes: Vec::new(),
                }),
            )
            .await
            .unwrap();

        let running = store
            .inspect(&SandboxLocator::Name {
                name: "observed".into(),
            })
            .await
            .unwrap();
        assert_eq!(running.runtime_boot_id, Some(RuntimeBootId([5; 16])));
        assert_eq!(running.endpoints.unwrap().agent, "/tmp/observed.agent.sock");

        let touch = Mutation {
            supervisor_request_id: request_id(90),
            expected_catalog_revision: None,
            intent: microsandbox_protocol::supervisor::TouchSandboxIntent {
                sandbox: SandboxLocator::Lineage {
                    lineage_id: lineage,
                },
                observed_at_unix_ms: 1,
            },
        };
        store
            .accept_scoped_mutation(
                "sandbox.touch",
                touch.supervisor_request_id,
                touch.expected_catalog_revision,
                &touch.intent.sandbox,
                &wire::encode(&touch).unwrap(),
            )
            .await
            .unwrap();
        let touch = store.claim_next_operation().await.unwrap().unwrap();
        assert_eq!(touch.target_runtime_boot_id, Some(RuntimeBootId([5; 16])));
        store.mark_effect_issued(&touch.effect_id).await.unwrap();
        store
            .complete_effect(&touch, Ok(success_result()))
            .await
            .unwrap();

        store
            .write
            .execute_unprepared("UPDATE run SET status = 'Terminated' WHERE pid = 4321")
            .await
            .unwrap();
        assert_eq!(store.reconcile_terminated_runs().await.unwrap(), 1);
        assert_eq!(store.reconcile_terminated_runs().await.unwrap(), 0);
        let stopped = store
            .inspect(&SandboxLocator::Name {
                name: "observed".into(),
            })
            .await
            .unwrap();
        assert_eq!(stopped.observed_state, ObservedSandboxState::Failed);
        assert!(stopped.runtime_boot_id.is_none());
        assert!(stopped.endpoints.is_none());
    }

    #[tokio::test]
    async fn released_runtime_ownership_is_finalized_with_durable_ephemeral_cleanup() {
        let store = store().await;
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, active_config, status, network_slot, ephemeral) VALUES ('crashed-runtime', '{}', '{}', 'Running', 42, 1);
                 UPDATE sandbox_local_control SET sandbox_lineage_id = X'4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d', preferred_control_mode = 'supervised', desired_lifecycle = 'running', observed_lifecycle = 'running' WHERE sandbox_name = 'crashed-runtime';
                 INSERT INTO run (sandbox_id, pid, status) SELECT id, 4747, 'Running' FROM sandbox WHERE name = 'crashed-runtime';
                 INSERT INTO supervisor_run (run_id, sandbox_lineage_id, control_mode, runtime_boot_id, observed_lifecycle, agent_endpoint) SELECT id, X'4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d', 'supervised', X'5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d', 'running', '/tmp/crashed-runtime.agent.sock' FROM run WHERE pid = 4747;",
            )
            .await
            .unwrap();

        let monitored = store.active_runtime_monitors().await.unwrap();
        assert_eq!(monitored.len(), 1);
        assert_eq!(monitored[0].sandbox_name, "crashed-runtime");
        store
            .write
            .execute_unprepared("UPDATE run SET pid = 4748 WHERE pid = 4747")
            .await
            .unwrap();
        assert!(!store.finalize_unowned_runtime(&monitored[0]).await.unwrap());
        store
            .write
            .execute_unprepared("UPDATE run SET pid = 4747 WHERE pid = 4748")
            .await
            .unwrap();
        store.write.execute_unprepared("UPDATE supervisor_run SET jail_plan_digest = X'01' WHERE agent_endpoint = '/tmp/crashed-runtime.agent.sock'").await.unwrap();
        assert!(
            !store.finalize_unowned_runtime(&monitored[0]).await.unwrap(),
            "jailed runs need the host cgroup/backing fence, not legacy finalization"
        );
        store.write.execute_unprepared("UPDATE supervisor_run SET jail_plan_digest = NULL WHERE agent_endpoint = '/tmp/crashed-runtime.agent.sock'").await.unwrap();
        assert!(store.finalize_unowned_runtime(&monitored[0]).await.unwrap());
        assert!(!store.finalize_unowned_runtime(&monitored[0]).await.unwrap());

        let state = store
            .read
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT s.status, s.active_config, s.network_slot, r.status AS run_status, r.termination_reason, r.termination_detail, sr.terminal_disposition, c.observed_lifecycle FROM sandbox s JOIN run r ON r.sandbox_id = s.id JOIN supervisor_run sr ON sr.run_id = r.id JOIN sandbox_local_control c ON c.sandbox_id = s.id WHERE s.name = 'crashed-runtime'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.try_get::<String>("", "status").unwrap(), "Crashed");
        assert!(
            state
                .try_get::<Option<String>>("", "active_config")
                .unwrap()
                .is_none()
        );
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
            state.try_get::<String>("", "termination_reason").unwrap(),
            "InternalError"
        );
        assert_eq!(
            state.try_get::<String>("", "termination_detail").unwrap(),
            "supervisor observed released runtime ownership"
        );
        assert_eq!(
            state.try_get::<String>("", "terminal_disposition").unwrap(),
            "runtime_ownership_released"
        );
        assert_eq!(
            state.try_get::<String>("", "observed_lifecycle").unwrap(),
            "failed"
        );
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_cleanup_obligation WHERE terminal_result IS NULL"
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_catalog_event WHERE event_kind = 'sandbox.runtime_terminated'"
            )
            .await
            .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn stale_runtime_monitor_cannot_finalize_a_replacement_boot() {
        let store = store().await;
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, active_config, status, network_slot, ephemeral) VALUES ('replacement-runtime', '{}', '{}', 'Running', 43, 0);
                 UPDATE sandbox_local_control SET sandbox_lineage_id = X'6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d', preferred_control_mode = 'supervised', desired_lifecycle = 'running', observed_lifecycle = 'running' WHERE sandbox_name = 'replacement-runtime';
                 INSERT INTO run (sandbox_id, pid, status) SELECT id, 4848, 'Running' FROM sandbox WHERE name = 'replacement-runtime';
                 INSERT INTO supervisor_run (run_id, sandbox_lineage_id, control_mode, runtime_boot_id, observed_lifecycle, agent_endpoint) SELECT id, X'6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d', 'supervised', X'7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d', 'running', '/tmp/replacement-runtime.agent.sock' FROM run WHERE pid = 4848;",
            )
            .await
            .unwrap();
        let stale = store.active_runtime_monitors().await.unwrap().remove(0);

        store
            .write
            .execute_unprepared(
                "UPDATE supervisor_run SET terminal_at = CURRENT_TIMESTAMP, terminal_disposition = 'superseded' WHERE run_id = (SELECT id FROM run WHERE pid = 4848);
                 UPDATE run SET status = 'Terminated', terminated_at = CURRENT_TIMESTAMP WHERE pid = 4848;
                 INSERT INTO run (sandbox_id, pid, status) SELECT id, 4949, 'Running' FROM sandbox WHERE name = 'replacement-runtime';
                 INSERT INTO supervisor_run (run_id, sandbox_lineage_id, control_mode, runtime_boot_id, observed_lifecycle, agent_endpoint) SELECT id, X'6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d', 'supervised', X'8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d', 'running', '/tmp/replacement-runtime.agent.sock' FROM run WHERE pid = 4949;",
            )
            .await
            .unwrap();

        assert!(!store.finalize_unowned_runtime(&stale).await.unwrap());
        let replacement = store
            .read
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT r.status, sr.terminal_at, s.status AS sandbox_status, s.network_slot FROM run r JOIN supervisor_run sr ON sr.run_id = r.id JOIN sandbox s ON s.id = r.sandbox_id WHERE r.pid = 4949",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            replacement.try_get::<String>("", "status").unwrap(),
            "Running"
        );
        assert!(
            replacement
                .try_get::<Option<String>>("", "terminal_at")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            replacement.try_get::<String>("", "sandbox_status").unwrap(),
            "Running"
        );
        assert_eq!(replacement.try_get::<i32>("", "network_slot").unwrap(), 43);
    }

    #[tokio::test]
    async fn terminal_supervised_ephemeral_cleanup_is_durable_and_releases_lineage() {
        let store = store().await;
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('cleanup-me', '{}', 'Stopped', 1);
                 UPDATE sandbox_local_control SET sandbox_lineage_id = X'2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c', preferred_control_mode = 'supervised', desired_lifecycle = 'stopped', observed_lifecycle = 'stopped' WHERE sandbox_name = 'cleanup-me';
                 INSERT INTO run (sandbox_id, pid, status) SELECT id, 4444, 'Terminated' FROM sandbox WHERE name = 'cleanup-me';
                 INSERT INTO supervisor_run (run_id, sandbox_lineage_id, control_mode, runtime_boot_id, observed_lifecycle, agent_endpoint) SELECT id, X'2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c', 'supervised', X'37373737373737373737373737373737', 'running', '/tmp/cleanup-me.agent.sock' FROM run WHERE pid = 4444;",
            )
            .await
            .unwrap();

        assert_eq!(store.reconcile_terminated_runs().await.unwrap(), 1);
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_cleanup_obligation WHERE terminal_result IS NULL"
            )
            .await
            .unwrap(),
            1
        );

        // A crash after claiming but before filesystem cleanup makes the same obligation pending.
        let first = store
            .claim_next_cleanup_obligation()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.sandbox_lineage_id, SandboxLineageId([44; 16]));
        store.recover_cleanup_obligations().await.unwrap();
        let claimed = store
            .claim_next_cleanup_obligation()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed.cleanup_id, first.cleanup_id);

        // This models the exact-authority filesystem executor, which deletes the sandbox row only
        // after its directory and runtime artifacts are gone.
        store
            .write
            .execute_unprepared("DELETE FROM sandbox WHERE name = 'cleanup-me'")
            .await
            .unwrap();
        store
            .complete_cleanup_obligation(&claimed, CleanupResolution::Completed, "removed")
            .await
            .unwrap();

        assert!(matches!(
            store
                .inspect(&SandboxLocator::Lineage {
                    lineage_id: SandboxLineageId([44; 16])
                })
                .await,
            Err(SupervisorServiceError::SandboxNotFound)
        ));
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_cleanup_obligation WHERE terminal_result IS NOT NULL"
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_deletion_tombstone WHERE sandbox_lineage_id = X'2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c'"
            )
            .await
            .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn cleanup_retry_preserves_the_obligation_and_cancellation_preserves_the_lineage() {
        let store = store().await;
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('cleanup-retry', '{}', 'Stopped', 1);
                 UPDATE sandbox_local_control SET sandbox_lineage_id = X'2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e', preferred_control_mode = 'supervised', desired_lifecycle = 'stopped', observed_lifecycle = 'stopped' WHERE sandbox_name = 'cleanup-retry';
                 INSERT INTO supervisor_cleanup_obligation (cleanup_id, sandbox_lineage_id, target_capability_identity, phase) VALUES (X'3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e', X'2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e', X'2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e', 'pending');",
            )
            .await
            .unwrap();

        let first = store
            .claim_next_cleanup_obligation()
            .await
            .unwrap()
            .unwrap();
        store
            .complete_cleanup_obligation(&first, CleanupResolution::Retry, "directory busy")
            .await
            .unwrap();

        let retry = store
            .read
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT phase, attempt_count, next_retry_at, terminal_result FROM supervisor_cleanup_obligation WHERE cleanup_id = X'3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retry.try_get::<String>("", "phase").unwrap(), "pending");
        assert_eq!(retry.try_get::<i64>("", "attempt_count").unwrap(), 1);
        assert!(
            retry
                .try_get::<Option<String>>("", "next_retry_at")
                .unwrap()
                .is_some()
        );
        assert!(
            retry
                .try_get::<Option<Vec<u8>>>("", "terminal_result")
                .unwrap()
                .is_none()
        );

        // Model a later due attempt that discovers an explicit ownership handoff. Canceling the
        // stale obligation must stop retrying without deleting the now-foreign sandbox lineage.
        store
            .write
            .execute_unprepared(
                "UPDATE supervisor_cleanup_obligation SET next_retry_at = datetime('now', '-1 second');
                 UPDATE sandbox_local_control SET preferred_control_mode = 'direct' WHERE sandbox_name = 'cleanup-retry';",
            )
            .await
            .unwrap();
        let second = store
            .claim_next_cleanup_obligation()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second.cleanup_id, first.cleanup_id);
        store
            .complete_cleanup_obligation(
                &second,
                CleanupResolution::Canceled,
                "ownership transferred",
            )
            .await
            .unwrap();

        let canceled = store
            .read
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT phase, attempt_count, terminal_result FROM supervisor_cleanup_obligation WHERE cleanup_id = X'3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(canceled.try_get::<String>("", "phase").unwrap(), "canceled");
        assert_eq!(canceled.try_get::<i64>("", "attempt_count").unwrap(), 2);
        assert!(
            canceled
                .try_get::<Option<Vec<u8>>>("", "terminal_result")
                .unwrap()
                .is_some()
        );
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM sandbox WHERE name = 'cleanup-retry'"
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_deletion_tombstone WHERE sandbox_lineage_id = X'2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e'"
            )
            .await
            .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn successful_stop_enqueues_ephemeral_cleanup_before_publishing_completion() {
        let store = store().await;
        let lineage = SandboxLineageId([45; 16]);
        store
            .accept_create(&durable(Mutation {
                supervisor_request_id: request_id(45),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: lineage,
                    name: "stop-cleanup".into(),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options:
                        microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                    isolation_profile: "none".into(),
                },
            }))
            .await
            .unwrap();
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('stop-cleanup', '{}', 'Running', 1); INSERT INTO run (sandbox_id, pid, status) SELECT id, 4545, 'Running' FROM sandbox WHERE name = 'stop-cleanup'",
            )
            .await
            .unwrap();
        let run_id = scalar_u64(&store.read, "SELECT id AS value FROM run WHERE pid = 4545")
            .await
            .unwrap() as i32;
        let create = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&create.effect_id).await.unwrap();
        store
            .complete_effect(
                &create,
                Ok(ExecutedEffect {
                    result: success_result().result,
                    runtime: Some(ObservedRuntime {
                        run_id,
                        runtime_boot_id: RuntimeBootId([45; 16]),
                        runtime_revision: 1,
                        lifecycle: "running".into(),
                        pid: 4545,
                        agent_endpoint: "/tmp/stop-cleanup.agent.sock".into(),
                    }),
                    child_runtimes: Vec::new(),
                }),
            )
            .await
            .unwrap();

        let stop = Mutation {
            supervisor_request_id: request_id(46),
            expected_catalog_revision: None,
            intent: SandboxActionIntent {
                sandbox: SandboxLocator::Lineage {
                    lineage_id: lineage,
                },
            },
        };
        store
            .accept_action("sandbox.stop", &stop, &wire::encode(&stop).unwrap())
            .await
            .unwrap();
        let stop = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&stop.effect_id).await.unwrap();
        store
            .complete_effect(&stop, Ok(success_result()))
            .await
            .unwrap();

        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_cleanup_obligation WHERE sandbox_lineage_id = X'2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d' AND terminal_result IS NULL"
            )
            .await
            .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn successful_remove_tombstones_lineage_and_releases_name() {
        let store = store().await;
        let lineage = SandboxLineageId([10; 16]);
        let create = Mutation {
            supervisor_request_id: request_id(10),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: lineage,
                name: "reusable".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        store.accept_create(&durable(create)).await.unwrap();
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        store
            .complete_effect(&claimed, Ok(success_result()))
            .await
            .unwrap();

        let remove = Mutation {
            supervisor_request_id: request_id(11),
            expected_catalog_revision: None,
            intent: SandboxActionIntent {
                sandbox: SandboxLocator::Lineage {
                    lineage_id: lineage,
                },
            },
        };
        store
            .accept_action("sandbox.remove", &remove, &wire::encode(&remove).unwrap())
            .await
            .unwrap();
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        store
            .complete_effect(&claimed, Ok(success_result()))
            .await
            .unwrap();

        assert!(matches!(
            store
                .inspect(&SandboxLocator::Name {
                    name: "reusable".into()
                })
                .await,
            Err(SupervisorServiceError::SandboxNotFound)
        ));
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_deletion_tombstone"
            )
            .await
            .unwrap(),
            1
        );

        let replacement = Mutation {
            supervisor_request_id: request_id(12),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([11; 16]),
                name: "reusable".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        store.accept_create(&durable(replacement)).await.unwrap();
    }

    #[tokio::test]
    async fn successful_stop_releases_a_lineage_when_ephemeral_exit_removed_its_row() {
        let store = store().await;
        let lineage = SandboxLineageId([61; 16]);
        store
            .accept_create(&durable(Mutation {
                supervisor_request_id: request_id(61),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: lineage,
                    name: "ephemeral-exit".into(),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options:
                        microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                    isolation_profile: "none".into(),
                },
            }))
            .await
            .unwrap();
        let create = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&create.effect_id).await.unwrap();
        store
            .complete_effect(&create, Ok(success_result()))
            .await
            .unwrap();
        let stop = Mutation {
            supervisor_request_id: request_id(62),
            expected_catalog_revision: None,
            intent: SandboxActionIntent {
                sandbox: SandboxLocator::Lineage {
                    lineage_id: lineage,
                },
            },
        };
        store
            .accept_action("sandbox.stop", &stop, &wire::encode(&stop).unwrap())
            .await
            .unwrap();
        let stop = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&stop.effect_id).await.unwrap();

        // The direct runtime's exact-identity ephemeral cleanup has already removed the sandbox
        // row by the time graceful stop reports completion.
        store
            .complete_effect(&stop, Ok(success_result()))
            .await
            .unwrap();

        assert!(matches!(
            store
                .inspect(&SandboxLocator::Lineage {
                    lineage_id: lineage
                })
                .await,
            Err(SupervisorServiceError::SandboxNotFound)
        ));
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_deletion_tombstone WHERE sandbox_lineage_id = X'3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d'"
            )
            .await
            .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn start_applies_explicit_mode_transition_only_while_terminal() {
        let store = store().await;
        let lineage = SandboxLineageId([13; 16]);
        let create = Mutation {
            supervisor_request_id: request_id(13),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: lineage,
                name: "mode-transition".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        store.accept_create(&durable(create)).await.unwrap();
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        store
            .complete_effect(&claimed, Ok(success_result()))
            .await
            .unwrap();
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('mode-transition', '{}', 'Running', 0); UPDATE sandbox_local_control SET sandbox_id = last_insert_rowid() WHERE sandbox_name = 'mode-transition'",
            )
            .await
            .unwrap();

        let running_start = Mutation {
            supervisor_request_id: request_id(14),
            expected_catalog_revision: None,
            intent: StartSandboxIntent {
                sandbox: SandboxLocator::Lineage {
                    lineage_id: lineage,
                },
                control_mode: Some(LocalControlMode::Direct),
                isolation_profile: Some("none".into()),
            },
        };
        assert!(matches!(
            store
                .accept_start(&running_start, &wire::encode(&running_start).unwrap())
                .await,
            Err(SupervisorServiceError::Conflict(_))
        ));

        let stop = Mutation {
            supervisor_request_id: request_id(15),
            expected_catalog_revision: None,
            intent: SandboxActionIntent {
                sandbox: SandboxLocator::Lineage {
                    lineage_id: lineage,
                },
            },
        };
        store
            .accept_action("sandbox.stop", &stop, &wire::encode(&stop).unwrap())
            .await
            .unwrap();
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        store
            .complete_effect(&claimed, Ok(success_result()))
            .await
            .unwrap();

        let transition = Mutation {
            supervisor_request_id: request_id(16),
            expected_catalog_revision: None,
            intent: StartSandboxIntent {
                sandbox: SandboxLocator::Lineage {
                    lineage_id: lineage,
                },
                control_mode: Some(LocalControlMode::Direct),
                isolation_profile: Some("none".into()),
            },
        };
        store
            .accept_start(&transition, &wire::encode(&transition).unwrap())
            .await
            .unwrap();
        let record = store
            .inspect(&SandboxLocator::Lineage {
                lineage_id: lineage,
            })
            .await
            .unwrap();
        assert_eq!(record.control_mode, LocalControlMode::Supervised);
        assert_eq!(record.desired_state, DesiredSandboxState::Stopped);
        assert_eq!(record.observed_state, ObservedSandboxState::Stopped);
        assert_eq!(record.isolation_profile, "none");

        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        store
            .complete_effect(&claimed, Ok(success_result()))
            .await
            .unwrap();
        let released = store
            .inspect(&SandboxLocator::Lineage {
                lineage_id: lineage,
            })
            .await
            .unwrap();
        assert_eq!(released.control_mode, LocalControlMode::Direct);
        assert_eq!(released.desired_state, DesiredSandboxState::Stopped);
        assert_eq!(released.observed_state, ObservedSandboxState::Stopped);
        assert_eq!(released.isolation_profile, "none");
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_run WHERE sandbox_lineage_id = X'0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d' AND terminal_at IS NULL"
            )
            .await
            .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn transient_input_work_is_blocked_first_and_reblocked_after_restart() {
        let store = store().await;
        let mutation = Mutation {
            supervisor_request_id: request_id(16),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([16; 16]),
                name: "private-image".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        let accepted = store
            .accept_create(&DurableMutation {
                mutation,
                input_requirements: vec![InputRequirement::RegistryAuth {
                    slot_id: microsandbox_protocol::supervisor::InputSlotId(1),
                    registry_reference: "registry.example/acme/image:latest".into(),
                }],
            })
            .await
            .unwrap()
            .operation;
        assert_eq!(accepted.lifecycle, OperationLifecycle::Blocked);
        assert_eq!(accepted.current_phase, "waiting_for_transient_input");
        assert!(store.claim_next_operation().await.unwrap().is_none());
        assert!(
            store
                .status(microsandbox_protocol::supervisor::LaunchProfile::Autostarted)
                .await
                .unwrap()
                .shutdown_eligible
        );

        let requirements = store
            .input_requirements_for_attachment(
                accepted.operation_id,
                accepted.supervisor_request_id,
            )
            .await
            .unwrap();
        assert_eq!(requirements.len(), 1);
        let active = store
            .activate_after_input_attachment(accepted.operation_id)
            .await
            .unwrap();
        assert_eq!(active.lifecycle, OperationLifecycle::Pending);

        assert_eq!(store.recover_missing_transient_inputs().await.unwrap(), 1);
        let recovered = store.operation(accepted.operation_id).await.unwrap();
        assert_eq!(recovered.lifecycle, OperationLifecycle::Blocked);
        assert_eq!(recovered.current_phase, "waiting_for_transient_input");
        assert!(
            recovered
                .safe_actions
                .contains(&OperationAction::ResubmitInputs)
        );
    }

    #[tokio::test]
    async fn issued_effect_recovery_is_fenced_for_inspection_and_never_replayed_implicitly() {
        let store = store().await;
        let create = Mutation {
            supervisor_request_id: request_id(17),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([17; 16]),
                name: "uncertain".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        store.accept_create(&durable(create)).await.unwrap();
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();

        store.recover_incomplete_effects().await.unwrap();

        let recovering = store.operation(claimed.operation_id).await.unwrap();
        assert_eq!(recovering.lifecycle, OperationLifecycle::Recovering);
        assert_eq!(recovering.current_phase, "inspecting_issued_effect");
        let issued = store.recovering_effects().await.unwrap();
        assert_eq!(issued.len(), 1);
        assert_eq!(issued[0].operation_id, claimed.operation_id);
        assert!(store.claim_next_operation().await.unwrap().is_none());

        store
            .complete_effect(
                &issued[0],
                Err(microsandbox_protocol::supervisor::SupervisorError {
                    code: "effect_outcome_uncertain".into(),
                    retry_class: microsandbox_protocol::supervisor::RetryClass::AfterInspect,
                    safe_action: microsandbox_protocol::supervisor::SafeAction::Inspect,
                    message: "external state did not prove the issued create".into(),
                    details: Vec::new(),
                }),
            )
            .await
            .unwrap();

        let operation = store.operation(claimed.operation_id).await.unwrap();
        assert_eq!(operation.lifecycle, OperationLifecycle::Failed);
        assert_eq!(
            operation.error.as_ref().map(|error| error.code.as_str()),
            Some("effect_outcome_uncertain")
        );
        assert!(operation.safe_actions.contains(&OperationAction::Inspect));
        let sandbox = store
            .inspect(&SandboxLocator::Name {
                name: "uncertain".into(),
            })
            .await
            .unwrap();
        assert_eq!(sandbox.observed_state, ObservedSandboxState::Uncertain);
        assert!(sandbox.active_operation_id.is_none());
        assert_eq!(
            sandbox
                .recovery_error
                .as_ref()
                .map(|error| error.code.as_str()),
            Some("effect_outcome_uncertain")
        );

        let retry = Mutation {
            supervisor_request_id: request_id(18),
            expected_catalog_revision: None,
            intent: OperationSelector {
                operation_id: claimed.operation_id,
            },
        };
        assert!(matches!(
            store
                .act_on_operation("operation.retry", &retry, &wire::encode(&retry).unwrap())
                .await,
            Err(SupervisorServiceError::Conflict(_))
        ));
        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_effect"
            )
            .await
            .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn issued_effect_receipt_survives_recovery_and_can_finalize_without_reissue() {
        let store = store().await;
        let create = Mutation {
            supervisor_request_id: request_id(19),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([19; 16]),
                name: "receipt-recovery".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        store.accept_create(&durable(create)).await.unwrap();
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        let expected = success_result();
        store
            .record_effect_execution_receipt(&claimed, &expected)
            .await
            .unwrap();

        store.recover_incomplete_effects().await.unwrap();
        let recovering = store.recovering_effects().await.unwrap();
        assert_eq!(recovering.len(), 1);
        assert_eq!(
            store
                .effect_execution_receipt(&recovering[0])
                .await
                .unwrap(),
            Some(expected.clone())
        );

        store
            .complete_effect(&recovering[0], Ok(expected))
            .await
            .unwrap();
        let operation = store.operation(claimed.operation_id).await.unwrap();
        assert_eq!(operation.lifecycle, OperationLifecycle::Succeeded);
    }

    #[tokio::test]
    async fn reads_are_safe_and_pending_operations_can_be_canceled_idempotently() {
        let store = store().await;
        let create = Mutation {
            supervisor_request_id: request_id(3),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([9; 16]),
                name: "listed".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        let accepted = store
            .accept_create(&durable(create.clone()))
            .await
            .unwrap()
            .operation;
        let disposition = store
            .request_disposition(create.supervisor_request_id)
            .await
            .unwrap();
        assert_eq!(disposition.operation_id, Some(accepted.operation_id));

        let page = store.list_sandboxes(1, &[]).await.unwrap();
        assert_eq!(page.sandboxes[0].name, "listed");
        assert!(page.next_cursor.is_empty());
        assert!(store.list_sandboxes(1, &[0; 32]).await.is_err());

        let cancel = Mutation {
            supervisor_request_id: request_id(4),
            expected_catalog_revision: Some(1),
            intent: OperationSelector {
                operation_id: accepted.operation_id,
            },
        };
        let payload = wire::encode(&cancel).unwrap();
        let canceled = store
            .act_on_operation("operation.cancel", &cancel, &payload)
            .await
            .unwrap();
        assert_eq!(canceled.lifecycle, OperationLifecycle::Canceled);
        assert!(matches!(
            store
                .inspect(&SandboxLocator::Name {
                    name: "listed".into()
                })
                .await,
            Err(SupervisorServiceError::SandboxNotFound)
        ));
        assert_eq!(
            store
                .act_on_operation("operation.cancel", &cancel, &payload)
                .await
                .unwrap(),
            canceled
        );
    }

    #[tokio::test]
    async fn catalog_retention_advances_the_resumable_cursor_boundary() {
        let store = store().await;
        for index in 1..=MAX_RETAINED_CATALOG_EVENTS + 2 {
            let byte = u8::try_from(index).unwrap();
            let mutation = Mutation {
                supervisor_request_id: request_id(byte),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: SandboxLineageId([byte; 16]),
                    name: format!("retained-{index}"),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options:
                        microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                    isolation_profile: "none".into(),
                },
            };
            store.accept_create(&durable(mutation)).await.unwrap();
        }

        assert_eq!(store.oldest_catalog_revision().await.unwrap(), 2);
        let compacted = match store
            .catalog_events(&WatchCatalog {
                after_revision: 1,
                sandbox_lineage_ids: Vec::new(),
                operation_ids: Vec::new(),
                event_families: Vec::new(),
            })
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("old watch cursor unexpectedly remained resumable"),
        };
        let SupervisorServiceError::RevisionCompacted(details) = compacted else {
            panic!("old watch cursor did not return typed compaction details")
        };
        assert_eq!(details.oldest_available_revision, 2);
        assert_eq!(
            details.current_catalog_revision,
            store.catalog_revision().await.unwrap()
        );
        let snapshot = store
            .list_sandboxes(100, &details.compact_snapshot_token)
            .await
            .unwrap();
        assert_eq!(snapshot.catalog_revision, details.current_catalog_revision);
        assert_eq!(snapshot.sandboxes.len(), MAX_RETAINED_CATALOG_EVENTS + 2);
        let retained = store
            .catalog_events(&WatchCatalog {
                after_revision: 2,
                sandbox_lineage_ids: Vec::new(),
                operation_ids: Vec::new(),
                event_families: Vec::new(),
            })
            .await
            .unwrap();
        assert_eq!(retained.events.len(), MAX_RETAINED_CATALOG_EVENTS);
    }

    #[tokio::test]
    async fn catalog_retention_also_enforces_the_byte_window() {
        let store = store().await;
        store
            .write
            .transaction(|transaction| async move {
                for revision in 1_i64..=3 {
                    transaction
                        .execute_raw(statement(
                            "INSERT INTO supervisor_catalog_event (catalog_revision, event_kind, body) VALUES (?, 'large.event', ?)",
                            vec![revision.into(), vec![0_u8; 40 * 1024].into()],
                        ))
                        .await?;
                    prune_catalog_events(&transaction).await?;
                }
                Ok::<_, SupervisorServiceError>((transaction, ()))
            })
            .await
            .unwrap();

        assert_eq!(
            scalar_u64(
                &store.read,
                "SELECT COUNT(*) AS value FROM supervisor_catalog_event"
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(store.oldest_catalog_revision().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn fork_completion_records_child_supervisor_runs_for_exit_monitoring() {
        let store = store().await;
        let parent_lineage = SandboxLineageId([60; 16]);
        let child_lineage_a = SandboxLineageId([61; 16]);
        let child_lineage_b = SandboxLineageId([64; 16]);
        let create = Mutation {
            supervisor_request_id: request_id(60),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: parent_lineage,
                name: "fork-parent".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        store.accept_create(&durable(create)).await.unwrap();
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('fork-parent', '{}', 'Running', 0); INSERT INTO run (sandbox_id, pid, status) SELECT id, 6001, 'Running' FROM sandbox WHERE name = 'fork-parent'",
            )
            .await
            .unwrap();
        let parent_run_id = scalar_u64(&store.read, "SELECT id AS value FROM run WHERE pid = 6001")
            .await
            .unwrap() as i32;
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        let parent_runtime = ObservedRuntime {
            run_id: parent_run_id,
            runtime_boot_id: RuntimeBootId([62; 16]),
            runtime_revision: 1,
            lifecycle: "running".into(),
            pid: 6001,
            agent_endpoint: "/tmp/fork-parent.agent.sock".into(),
        };
        store
            .complete_effect(
                &claimed,
                Ok(ExecutedEffect {
                    result: success_result().result,
                    runtime: Some(parent_runtime.clone()),
                    child_runtimes: Vec::new(),
                }),
            )
            .await
            .unwrap();

        let fork = Mutation {
            supervisor_request_id: request_id(61),
            expected_catalog_revision: None,
            intent: ForkSandboxIntent {
                sandbox: SandboxLocator::Lineage {
                    lineage_id: parent_lineage,
                },
                children: vec![
                    microsandbox_protocol::supervisor::ForkChild {
                        sandbox_lineage_id: child_lineage_a,
                        name: "fork-child-a".into(),
                        patch: Some(VersionedDocument {
                            schema_generation: 1,
                            cbor: vec![0xa0],
                        }),
                    },
                    microsandbox_protocol::supervisor::ForkChild {
                        sandbox_lineage_id: child_lineage_b,
                        name: "fork-child-b".into(),
                        patch: Some(VersionedDocument {
                            schema_generation: 1,
                            cbor: vec![0xa0],
                        }),
                    },
                ],
                options: microsandbox_protocol::supervisor::ForkSandboxOptions {
                    guest_flush: microsandbox_types::GuestFlush::Auto,
                    record_integrity: false,
                },
            },
        };
        let payload = wire::encode(&fork).unwrap();
        store.accept_fork(&fork, &payload).await.unwrap();
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('fork-child-a', '{}', 'Running', 0), ('fork-child-b', '{}', 'Running', 0); INSERT INTO run (sandbox_id, pid, status) SELECT id, 6002, 'Running' FROM sandbox WHERE name = 'fork-child-a'; INSERT INTO run (sandbox_id, pid, status) SELECT id, 6003, 'Running' FROM sandbox WHERE name = 'fork-child-b'",
            )
            .await
            .unwrap();
        let child_run_a = scalar_u64(&store.read, "SELECT id AS value FROM run WHERE pid = 6002")
            .await
            .unwrap() as i32;
        let child_run_b = scalar_u64(&store.read, "SELECT id AS value FROM run WHERE pid = 6003")
            .await
            .unwrap() as i32;
        let fork_claimed = store.claim_next_operation().await.unwrap().unwrap();
        store
            .mark_effect_issued(&fork_claimed.effect_id)
            .await
            .unwrap();
        let fork_result = ForkSandboxResult {
            children: vec![
                microsandbox_protocol::supervisor::ForkChildResult {
                    name: "fork-child-a".into(),
                    error: None,
                },
                microsandbox_protocol::supervisor::ForkChildResult {
                    name: "fork-child-b".into(),
                    error: None,
                },
            ],
        };
        store
            .complete_effect(
                &fork_claimed,
                Ok(ExecutedEffect {
                    result: VersionedDocument {
                        schema_generation: 1,
                        cbor: wire::encode(&fork_result).unwrap(),
                    },
                    runtime: Some(parent_runtime),
                    child_runtimes: vec![
                        ObservedChildRuntime {
                            sandbox_lineage_id: child_lineage_a,
                            runtime: ObservedRuntime {
                                run_id: child_run_a,
                                runtime_boot_id: RuntimeBootId([63; 16]),
                                runtime_revision: 1,
                                lifecycle: "running".into(),
                                pid: 6002,
                                agent_endpoint: "/tmp/fork-child-a.agent.sock".into(),
                            },
                        },
                        ObservedChildRuntime {
                            sandbox_lineage_id: child_lineage_b,
                            runtime: ObservedRuntime {
                                run_id: child_run_b,
                                runtime_boot_id: RuntimeBootId([65; 16]),
                                runtime_revision: 1,
                                lifecycle: "running".into(),
                                pid: 6003,
                                agent_endpoint: "/tmp/fork-child-b.agent.sock".into(),
                            },
                        },
                    ],
                }),
            )
            .await
            .unwrap();

        let monitors = store.active_runtime_monitors().await.unwrap();
        let child_a = monitors
            .iter()
            .find(|monitor| monitor.sandbox_name == "fork-child-a")
            .expect("first batch fork child should be registered in supervisor_run");
        assert_eq!(child_a.run_id, child_run_a);
        assert_eq!(child_a.pid, Some(6002));
        assert_eq!(child_a.sandbox_lineage_id, child_lineage_a);

        let child_b = monitors
            .iter()
            .find(|monitor| monitor.sandbox_name == "fork-child-b")
            .expect("second batch fork child should be registered in supervisor_run");
        assert_eq!(child_b.run_id, child_run_b);
        assert_eq!(child_b.pid, Some(6003));
        assert_eq!(child_b.sandbox_lineage_id, child_lineage_b);
    }

    #[tokio::test]
    async fn drain_completion_keeps_active_run_monitored_until_exit() {
        let store = store().await;
        let lineage = SandboxLineageId([70; 16]);
        let create = Mutation {
            supervisor_request_id: request_id(70),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: lineage,
                name: "drain-box".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        store.accept_create(&durable(create)).await.unwrap();
        store
            .write
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('drain-box', '{}', 'Running', 0); INSERT INTO run (sandbox_id, pid, status) SELECT id, 7001, 'Running' FROM sandbox WHERE name = 'drain-box'",
            )
            .await
            .unwrap();
        let run_id = scalar_u64(&store.read, "SELECT id AS value FROM run WHERE pid = 7001")
            .await
            .unwrap() as i32;
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        store
            .complete_effect(
                &claimed,
                Ok(ExecutedEffect {
                    result: success_result().result,
                    runtime: Some(ObservedRuntime {
                        run_id,
                        runtime_boot_id: RuntimeBootId([71; 16]),
                        runtime_revision: 1,
                        lifecycle: "running".into(),
                        pid: 7001,
                        agent_endpoint: "/tmp/drain-box.agent.sock".into(),
                    }),
                    child_runtimes: Vec::new(),
                }),
            )
            .await
            .unwrap();

        let drain = Mutation {
            supervisor_request_id: request_id(71),
            expected_catalog_revision: None,
            intent: SandboxActionIntent {
                sandbox: SandboxLocator::Lineage {
                    lineage_id: lineage,
                },
            },
        };
        let payload = wire::encode(&drain).unwrap();
        store
            .accept_action("sandbox.drain", &drain, &payload)
            .await
            .unwrap();
        let drain_claimed = store.claim_next_operation().await.unwrap().unwrap();
        store
            .mark_effect_issued(&drain_claimed.effect_id)
            .await
            .unwrap();
        // Guest is still draining (`sandbox.status = 'Draining'`, `run.status = 'Running'`).
        store
            .write
            .execute_unprepared("UPDATE sandbox SET status = 'Draining' WHERE name = 'drain-box'")
            .await
            .unwrap();
        store
            .complete_effect(&drain_claimed, Ok(success_result()))
            .await
            .unwrap();

        let record = store
            .inspect(&SandboxLocator::Lineage {
                lineage_id: lineage,
            })
            .await
            .unwrap();
        assert_eq!(record.observed_state, ObservedSandboxState::Stopping);
        let monitors = store.active_runtime_monitors().await.unwrap();
        assert!(
            monitors.iter().any(|monitor| monitor.run_id == run_id),
            "draining run must stay in active_runtime_monitors until the VM exits"
        );

        // Once the guest exits and updates the catalog run to Terminated, reconciliation
        // marks the lineage stopped and closes the supervisor_run row.
        store
            .write
            .execute_unprepared(
                "UPDATE run SET status = 'Terminated', terminated_at = CURRENT_TIMESTAMP WHERE pid = 7001; UPDATE sandbox SET status = 'Stopped' WHERE name = 'drain-box'",
            )
            .await
            .unwrap();
        assert_eq!(store.reconcile_terminated_runs().await.unwrap(), 1);
        let stopped = store
            .inspect(&SandboxLocator::Lineage {
                lineage_id: lineage,
            })
            .await
            .unwrap();
        assert_eq!(stopped.observed_state, ObservedSandboxState::Stopped);
        assert!(store.active_runtime_monitors().await.unwrap().is_empty());
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn jailed_tls_create_and_restore_persist_generation_two_for_downgraded_recovery() {
        let dir = crate::test_home::private_home();
        let db_path = dir.path().join("msb.db");
        let pools = DbPools::open(&db_path, 2, Duration::from_secs(5), Duration::from_secs(5))
            .await
            .unwrap();
        Migrator::up(pools.write().inner(), None).await.unwrap();
        let store = SupervisorStore::from_pools(&pools);

        let mut config = microsandbox::SandboxConfig::default();
        config.spec.name = "tls-jailed-create".into();
        config.spec.network.enabled = true;
        config.spec.network.tls = Some(microsandbox_types::TlsConfig {
            enabled: true,
            ..Default::default()
        });
        let create_spec =
            microsandbox::supervisor_construction_document(&config, None, true).unwrap();
        assert_eq!(create_spec.schema_generation, 2);

        let create = DurableMutation {
            mutation: Mutation {
                supervisor_request_id: request_id(90),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: SandboxLineageId([90; 16]),
                    name: "tls-jailed-create".into(),
                    spec: create_spec.clone(),
                    create_options:
                        microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                    isolation_profile: "none".into(),
                },
            },
            input_requirements: Vec::new(),
        };
        store.accept_create(&create).await.unwrap();

        let mut restore_config = config.clone();
        restore_config.spec.name = "tls-disk-restore".into();
        let options = microsandbox::supervisor_construction_document(
            &restore_config,
            Some(microsandbox::snapshot::SnapshotReference::Id(
                "snap:cold".into(),
            )),
            true,
        )
        .unwrap();
        assert_eq!(options.schema_generation, 2);

        let restore = DurableMutation {
            mutation: Mutation {
                supervisor_request_id: request_id(91),
                expected_catalog_revision: None,
                intent: RestoreSnapshotIntent {
                    sandbox_lineage_id: SandboxLineageId([91; 16]),
                    name: "tls-disk-restore".into(),
                    options: options.clone(),
                    create_options:
                        microsandbox_protocol::supervisor::SandboxCreateOptions::default(),
                    isolation_profile: "none".into(),
                },
            },
            input_requirements: Vec::new(),
        };
        store.accept_restore(&restore).await.unwrap();
        drop(store);
        drop(pools);

        // Simulate supervisor crash & replacement between acceptance and execution: a freshly
        // opened store claims both durable operations and still sees `schema_generation == 2`,
        // which `v0.9.0-rc.2` rejects before `prepare_create_target` can stop a `--replace` target.
        let reopened_pools =
            DbPools::open(&db_path, 2, Duration::from_secs(5), Duration::from_secs(5))
                .await
                .unwrap();
        let replacement_store = SupervisorStore::from_pools(&reopened_pools);

        let first = replacement_store
            .claim_next_operation()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.kind, "sandbox.create");
        let persisted_create: Mutation<CreateSandboxIntent> =
            wire::decode_record(&first.canonical_intent).unwrap();
        assert_eq!(persisted_create.intent.spec.schema_generation, 2);
        let decoded_create =
            microsandbox::supervisor_construction_config(&persisted_create.intent.spec, false)
                .unwrap();
        assert_eq!(decoded_create.spec.name, "tls-jailed-create");

        let second = replacement_store
            .claim_next_operation()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second.kind, "snapshot.restore");
        let persisted_restore: Mutation<RestoreSnapshotIntent> =
            wire::decode_record(&second.canonical_intent).unwrap();
        assert_eq!(persisted_restore.intent.options.schema_generation, 2);
        let decoded_restore =
            microsandbox::supervisor_construction_config(&persisted_restore.intent.options, true)
                .unwrap();
        assert_eq!(decoded_restore.spec.name, "tls-disk-restore");

        // Future unknown generations are rejected at admission on both create and restore.
        let mut unsupported_create = create;
        unsupported_create.mutation.supervisor_request_id = request_id(92);
        unsupported_create.mutation.intent.sandbox_lineage_id = SandboxLineageId([92; 16]);
        unsupported_create.mutation.intent.name = "tls-jailed-create-v3".into();
        unsupported_create.mutation.intent.spec.schema_generation = 3;
        assert!(
            replacement_store
                .accept_create(&unsupported_create)
                .await
                .is_err()
        );

        let mut unsupported_restore = restore;
        unsupported_restore.mutation.supervisor_request_id = request_id(93);
        unsupported_restore.mutation.intent.sandbox_lineage_id = SandboxLineageId([93; 16]);
        unsupported_restore.mutation.intent.name = "tls-disk-restore-v3".into();
        unsupported_restore
            .mutation
            .intent
            .options
            .schema_generation = 3;
        assert!(
            replacement_store
                .accept_restore(&unsupported_restore)
                .await
                .is_err()
        );
    }
}
