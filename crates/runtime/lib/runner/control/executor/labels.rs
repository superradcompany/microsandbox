//! Runtime-owned active-label changes under the existing mutation authority.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use microsandbox_db::DbWriteConnection;
use microsandbox_protocol::codec;
use microsandbox_protocol::control::{
    ControlError, ErrorEffect, SecretInstallBatch, SecretsInstall,
};
use microsandbox_protocol::exec::{ExecDefaultsUpdateRequest, ExecDefaultsUpdated};
use microsandbox_protocol::labels::{
    CallerOverridesDelta, ExecDefaultsUpdate, LabelsRequest, LabelsResponse, WorkdirUpdate,
};
use microsandbox_protocol::message::{Message, MessageType};
use microsandbox_types::EnvVar;
use sea_orm::{ActiveValue::Set, ConnectionTrait, DbBackend, DbErr, EntityTrait, Statement};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::RuntimeControlExecutor;
#[cfg(feature = "net")]
use super::secrets::SecretInstallation;
use crate::control::RuntimeLifecycle;
use crate::retention::{RetentionJournal, RetentionTransition, catalog_file_identity};
use crate::runner::workload_control::{WORKLOAD_CONTROL_ID, WorkloadControl};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const EXEC_DEFAULTS_TIMEOUT: Duration = Duration::from_secs(2);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

enum DesiredConfig<'a> {
    Complete(&'a str),
    Delta {
        expected: &'a str,
        encoded: &'a str,
        overrides: Option<&'a CallerOverridesDelta>,
    },
}

struct ActiveMetadataUpdate<'a> {
    labels_set: &'a BTreeMap<String, String>,
    labels_remove: &'a [String],
    exec_defaults: Option<&'a ExecDefaultsUpdate>,
    guest: Option<&'a Arc<WorkloadControl>>,
    #[cfg(feature = "net")]
    install: Option<SecretInstallation<'a>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RuntimeControlExecutor {
    pub(crate) fn labels_request(
        &self,
        request: LabelsRequest,
    ) -> Result<LabelsResponse, ControlError> {
        self.commit_metadata(request, None)
    }

    pub(crate) fn secrets_install_supported(&self) -> bool {
        #[cfg(feature = "net")]
        {
            self.secrets.is_some()
                && self.network_settings.is_some()
                && self.signal_workload.supports_exec_defaults()
        }
        #[cfg(not(feature = "net"))]
        {
            false
        }
    }

    pub(crate) fn install_secrets(&self, request: SecretsInstall) -> Result<(), ControlError> {
        if !self.secrets_install_supported() {
            return Err(error(
                "unsupported_feature",
                "live secret installation is unavailable",
            ));
        }
        let delta = LabelsRequest::UpdateDelta {
            runtime_boot_id: request.runtime_boot_id,
            expected_active_sha256: request.expected_active_sha256,
            expected_desired_sha256: request.expected_desired_sha256,
            desired_delta_json: request.desired_delta_json,
            caller_overrides: Some(request.caller_overrides),
            set: request.set,
            remove: request.remove,
            exec_defaults: request.exec_defaults,
        };
        self.commit_metadata(delta, Some(request.batch)).map(|_| ())
    }

    fn commit_metadata(
        &self,
        request: LabelsRequest,
        install: Option<SecretInstallBatch>,
    ) -> Result<LabelsResponse, ControlError> {
        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        #[cfg(feature = "net")]
        if install.is_some() && (state.guest_trust_uncertain || state.user_pause.is_some()) {
            return Err(error(
                "runtime_busy",
                "cannot install secrets while paused or guest trust is uncertain",
            ));
        }
        #[cfg(not(feature = "net"))]
        if install.is_some() {
            return Err(error(
                "unsupported_feature",
                "runtime was built without networking",
            ));
        }
        let runtime_boot_id = state.runtime_boot_id.clone();
        let (expected_boot, expected_active_sha256, desired, set, remove, exec_defaults) =
            match &request {
                LabelsRequest::Hello => {
                    return Ok(LabelsResponse::Supported {
                        runtime_boot_id,
                        config_delta: true,
                        caller_overrides_delta: true,
                        exec_defaults: true,
                        guest_exec_defaults: self.signal_workload.supports_exec_defaults(),
                    });
                }
                LabelsRequest::Update {
                    runtime_boot_id,
                    expected_active_sha256,
                    desired_config_json,
                    set,
                    remove,
                } => (
                    runtime_boot_id,
                    expected_active_sha256,
                    DesiredConfig::Complete(desired_config_json),
                    set,
                    remove,
                    None,
                ),
                LabelsRequest::UpdateDelta {
                    runtime_boot_id,
                    expected_active_sha256,
                    expected_desired_sha256,
                    desired_delta_json,
                    caller_overrides,
                    exec_defaults,
                    set,
                    remove,
                } => (
                    runtime_boot_id,
                    expected_active_sha256,
                    DesiredConfig::Delta {
                        expected: expected_desired_sha256,
                        encoded: desired_delta_json,
                        overrides: caller_overrides.as_ref(),
                    },
                    set,
                    remove,
                    exec_defaults.as_ref(),
                ),
                _ => {
                    return Err(error(
                        "unsupported_operation",
                        "unsupported label operation",
                    ));
                }
            };
        if expected_boot != &runtime_boot_id {
            return Err(error(
                "runtime_changed",
                "label update belongs to another runtime",
            ));
        }
        if state.lifecycle != RuntimeLifecycle::Running
            || self.signal_workload.exec_defaults_pending()
            || state.retention.record().pending == Some(RetentionTransition::Start)
        {
            return Err(error(
                "runtime_busy",
                "runtime cannot currently accept label updates",
            ));
        }
        let revision = state.revision.checked_add(1).ok_or_else(|| {
            error(
                "revision_exhausted",
                "runtime mutation revision is exhausted",
            )
        })?;
        let result = self.signal_runtime.block_on(update_labels_plan(
            &mut state.retention,
            &self.retention_db,
            expected_active_sha256,
            desired,
            ActiveMetadataUpdate {
                labels_set: set,
                labels_remove: remove,
                exec_defaults,
                guest: Some(&self.signal_workload),
                #[cfg(feature = "net")]
                install: install.as_ref().map(|batch| SecretInstallation {
                    executor: self,
                    batch,
                    checkpoint: &mut state.checkpoint,
                    trust_uncertain: &mut state.guest_trust_uncertain,
                    placeholder_owners: &mut state.placeholder_owners,
                }),
            },
            |journal, source| journal.confirm(source),
        ));
        // Confirmation can fail after the catalog effect; fence subsequent mutations
        // with the advanced revision even when the caller receives an uncertain result.
        if result.is_ok()
            || result
                .as_ref()
                .is_err_and(|e| e.effect == ErrorEffect::Unknown)
        {
            state.revision = revision;
        }
        result?;
        Ok(LabelsResponse::Updated {
            runtime_boot_id,
            generation: state.retention.record().generation,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
async fn update_labels(
    journal: &mut RetentionJournal,
    db: &DbWriteConnection,
    expected: &str,
    desired_config_json: &str,
    set: &BTreeMap<String, String>,
    remove: &[String],
) -> Result<(), ControlError> {
    update_labels_with(
        journal,
        db,
        expected,
        desired_config_json,
        set,
        remove,
        |journal, source| journal.confirm(source),
    )
    .await
}

#[cfg(test)]
async fn update_labels_with(
    journal: &mut RetentionJournal,
    db: &DbWriteConnection,
    expected: &str,
    desired_config_json: &str,
    set: &BTreeMap<String, String>,
    remove: &[String],
    confirm: impl FnOnce(&mut RetentionJournal, Option<Value>) -> std::io::Result<()>,
) -> Result<(), ControlError> {
    update_labels_plan(
        journal,
        db,
        expected,
        DesiredConfig::Complete(desired_config_json),
        ActiveMetadataUpdate {
            labels_set: set,
            labels_remove: remove,
            exec_defaults: None,
            guest: None,
            #[cfg(feature = "net")]
            install: None,
        },
        confirm,
    )
    .await
}

async fn update_labels_plan(
    journal: &mut RetentionJournal,
    db: &DbWriteConnection,
    expected: &str,
    desired_plan: DesiredConfig<'_>,
    update: ActiveMetadataUpdate<'_>,
    confirm: impl FnOnce(&mut RetentionJournal, Option<Value>) -> std::io::Result<()>,
) -> Result<(), ControlError> {
    let ActiveMetadataUpdate {
        labels_set: set,
        labels_remove: remove,
        exec_defaults,
        guest,
        #[cfg(feature = "net")]
        install,
    } = update;
    // Match existing SDK rules: reserved keys may be removed to repair an old record.
    if set.keys().any(|key| {
        key.is_empty()
            || ["sandbox.", "microsandbox.", "service."]
                .iter()
                .any(|prefix| key.starts_with(prefix))
            || remove.contains(key)
    }) || expected.len() != 64
        || !expected.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(error("invalid_request", "invalid label update"));
    }
    if let Some(exec_defaults) = exec_defaults {
        validate_exec_defaults_update(exec_defaults)?;
    }
    let owner = journal.record().owner.clone();
    let file = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT file FROM pragma_database_list WHERE name = 'main'",
        ))
        .await
        .map_err(|_| error("configuration_not_applied", "cannot identify label catalog"))?
        .ok_or_else(|| error("runtime_changed", "label catalog is unavailable"))?;
    let path: String = file
        .try_get("", "file")
        .map_err(|_| error("runtime_changed", "label catalog is unavailable"))?;
    if catalog_file_identity(Path::new(&path)).ok() != Some(owner.catalog_file) {
        return Err(error("runtime_changed", "label catalog identity changed"));
    }
    // One atomic compare-and-set below repeats these predicates. Old catalog writers,
    // new run rows and same-name replacements cannot redirect this runtime's mutation.
    let predicate = "s.id = ? AND s.created_at IS ? AND s.status IN ('Running', 'Draining') \
        AND EXISTS (SELECT 1 FROM run r WHERE r.sandbox_id = s.id AND r.id = ? \
        AND r.started_at = ? AND r.status = 'Running' AND r.terminated_at IS NULL \
        AND r.pid = ? AND r.id = (SELECT MAX(id) FROM run WHERE sandbox_id = s.id))";
    let identity: Vec<sea_orm::Value> = vec![
        owner.sandbox_id.into(),
        owner.sandbox_created_at.clone().into(),
        owner.run_id.into(),
        owner.run_started_at.clone().into(),
        (std::process::id() as i64).into(),
    ];
    let overrides_column = if matches!(
        desired_plan,
        DesiredConfig::Delta {
            overrides: Some(_),
            ..
        }
    ) {
        ", s.caller_config_overrides"
    } else {
        ""
    };
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            format!("SELECT s.active_config, s.config{overrides_column} FROM sandbox s WHERE {predicate}"),
            identity.clone(),
        ))
        .await
        .map_err(|_| {
            error(
                "configuration_not_applied",
                "cannot read active label configuration",
            )
        })?
        .ok_or_else(|| {
            error(
                "runtime_changed",
                "label update no longer owns the active run",
            )
        })?;
    let before: Option<String> = row.try_get("", "active_config").map_err(|_| {
        error(
            "configuration_not_applied",
            "cannot read active label configuration",
        )
    })?;
    let before = before.ok_or_else(|| {
        error(
            "configuration_not_applied",
            "active label configuration is unavailable",
        )
    })?;
    if hex::encode(Sha256::digest(before.as_bytes())) != expected {
        return Err(error(
            "configuration_not_applied",
            "active configuration changed before label update",
        ));
    }
    // Resolve against the exact desired document selected by the SDK, not a typed
    // reconstruction. The transaction repeats this guard so old writers cannot be lost.
    let (desired_config_json, desired_before, overrides_update) = match desired_plan {
        DesiredConfig::Complete(json) => (json.to_owned(), None, None),
        DesiredConfig::Delta {
            expected,
            encoded,
            overrides,
        } => {
            let before: String = row.try_get("", "config").map_err(|_| {
                error(
                    "configuration_not_applied",
                    "cannot read desired configuration",
                )
            })?;
            if hex::encode(Sha256::digest(before.as_bytes())) != expected {
                return Err(error(
                    "configuration_not_applied",
                    "desired configuration changed before label update",
                ));
            }
            let json = microsandbox_protocol::labels_delta::apply(&before, encoded)
                .map_err(|_| error("invalid_request", "invalid desired configuration delta"))?;
            let update = if let Some(overrides) = overrides {
                let prior: Option<String> =
                    row.try_get("", "caller_config_overrides").map_err(|_| {
                        error("configuration_not_applied", "cannot read caller overrides")
                    })?;
                if prior
                    .as_ref()
                    .map(|s| hex::encode(Sha256::digest(s.as_bytes())))
                    != overrides.expected_sha256
                {
                    return Err(error(
                        "configuration_not_applied",
                        "caller overrides changed before label update",
                    ));
                }
                let next = microsandbox_protocol::labels_delta::apply(
                    prior.as_deref().unwrap_or("{}"),
                    &overrides.delta_json,
                )
                .map_err(|_| error("invalid_request", "invalid caller overrides delta"))?;
                let envelope: Value = serde_json::from_str(&next)
                    .map_err(|_| error("invalid_request", "invalid caller overrides"))?;
                if envelope.get("config_digest")
                    != Some(&serde_json::json!(
                        Sha256::digest(json.as_bytes()).as_slice()
                    ))
                    || !envelope
                        .get("caller_config_overrides")
                        .is_some_and(Value::is_object)
                {
                    return Err(error(
                        "invalid_request",
                        "caller overrides do not match resulting configuration",
                    ));
                }
                Some((prior, next))
            } else {
                None
            };
            (json, Some(before), update)
        }
    };
    // Keep the existing SDK transaction boundary: the full validated desired plan,
    // active label delta and index are committed together, even for mixed modifications.
    let desired: Value = serde_json::from_str(&desired_config_json)
        .map_err(|_| error("invalid_request", "invalid desired label configuration"))?;
    let object = desired
        .as_object()
        .ok_or_else(|| error("invalid_request", "invalid desired label configuration"))?;
    let indexed_labels: BTreeMap<String, String> = match object.get("labels") {
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|_| error("invalid_request", "invalid desired labels"))?,
        None => BTreeMap::new(),
    };
    if set
        .iter()
        .any(|(key, value)| indexed_labels.get(key) != Some(value))
        || remove.iter().any(|key| indexed_labels.contains_key(key))
    {
        return Err(error(
            "invalid_request",
            "desired labels do not match label update",
        ));
    }
    if let Some(exec_defaults) = exec_defaults {
        validate_desired_exec_defaults(object, exec_defaults)?;
    }
    let mut after: Value = serde_json::from_str(&before).map_err(|_| {
        error(
            "configuration_not_applied",
            "invalid active label configuration",
        )
    })?;
    let object = after.as_object_mut().ok_or_else(|| {
        error(
            "configuration_not_applied",
            "invalid active label configuration",
        )
    })?;
    let guest_update = match (guest, exec_defaults) {
        (Some(guest), Some(update)) if guest.supports_exec_defaults() && !update.is_empty() => {
            guest_exec_defaults_request(object, update).map(|request| (guest, request))
        }
        _ => None,
    };
    if !set.is_empty() || !remove.is_empty() {
        let labels = object
            .entry("labels")
            .or_insert_with(|| serde_json::json!({}))
            .as_object_mut()
            .ok_or_else(|| error("configuration_not_applied", "invalid active labels"))?;
        for (key, value) in set {
            labels.insert(key.clone(), value.clone().into());
        }
        for key in remove {
            labels.remove(key);
        }
    }
    if let Some(exec_defaults) = exec_defaults {
        apply_exec_defaults_to_active(object, exec_defaults)?;
    }
    #[cfg(feature = "net")]
    let (guest_update, mut prepared) = if let Some(install) = install {
        let guest = guest
            .filter(|guest| guest.supports_exec_defaults())
            .ok_or_else(|| {
                error(
                    "unsupported_feature",
                    "guest cannot install secret placeholders",
                )
            })?;
        let mut request = guest_update.map(|(_, request)| request).unwrap_or_default();
        let prepared = install.prepare(object, &desired, &mut request).await?;
        (Some((guest, request)), Some(prepared))
    } else {
        (guest_update, None)
    };
    let after_json = serde_json::to_string(&after)
        .map_err(|_| error("configuration_not_applied", "cannot encode updated labels"))?;
    // A valid catalog value is not evidence that an old writer's other settings were
    // applied. Preserve unknown source unless the journal/catalog provenance agrees.
    let selection = journal.select_live_configuration(db).await.map_err(|_| {
        error(
            "configuration_not_applied",
            "cannot validate retained label source",
        )
    })?;
    let known = selection.is_some();
    #[cfg(feature = "net")]
    let prior_source = prepared
        .as_ref()
        .and_then(|_| selection?.configuration().source.clone());
    let guest_update = if let Some((guest, request)) = guest_update {
        let frame = guest_exec_defaults_message(&request)?;
        let mut probe = request;
        probe.validate_only = true;
        let probe = guest_exec_defaults_message(&probe)?;
        tokio::time::timeout(
            EXEC_DEFAULTS_TIMEOUT,
            send_guest_exec_defaults(guest, probe),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| {
            error(
                "configuration_not_applied",
                "guest cannot accept exec defaults updates",
            )
        })?;

        let gate = guest.gate();
        if !matches!(
            tokio::time::timeout(EXEC_DEFAULTS_TIMEOUT, guest.parked_position()).await,
            Ok(Ok(_))
        ) {
            gate.release();
            return Err(error(
                "configuration_not_applied",
                "could not pause guest input to update exec defaults",
            ));
        }
        Some((guest, frame, gate))
    } else {
        None
    };
    if journal.begin_modify().is_err() {
        if let Some((_, _, gate)) = &guest_update {
            gate.release();
        }
        return Err(error(
            "configuration_not_applied",
            "label change refused before application: cannot record configuration transition",
        ));
    }
    #[cfg(feature = "net")]
    if let Some(install) = &mut prepared
        && let Err(error) = install.install_trust().await
    {
        if error.effect == ErrorEffect::None {
            let _ = journal.confirm(prior_source);
        }
        if let Some((_, _, gate)) = &guest_update {
            gate.release();
        }
        return Err(error);
    }
    let mut values = vec![after_json.into(), desired_config_json.to_owned().into()];
    let overrides_set = if let Some((_, next)) = &overrides_update {
        values.push(next.clone().into());
        ", caller_config_overrides = ?"
    } else {
        ""
    };
    values.extend(identity);
    values.push(before.clone().into());
    let desired_predicate = if let Some(before) = desired_before {
        values.push(before.into());
        " AND s.config = ?"
    } else {
        ""
    };
    let overrides_predicate = if let Some((prior, _)) = overrides_update {
        values.push(prior.into());
        " AND s.caller_config_overrides IS ?"
    } else {
        ""
    };
    if let Some((guest, _, _)) = &guest_update {
        guest.set_exec_defaults_pending(true);
    }
    let changed: Result<bool, DbErr> = db.transaction(|txn| {
        let values = values.clone();
        let indexed_labels = indexed_labels.clone();
        let predicate = predicate.to_owned();
        async move {
            let changed = txn.execute_raw(Statement::from_sql_and_values(DbBackend::Sqlite,
                format!("UPDATE sandbox AS s SET active_config = ?, config = ?{overrides_set}, updated_at = CURRENT_TIMESTAMP WHERE {predicate} AND s.active_config = ?{desired_predicate}{overrides_predicate}"), values)).await?;
            if changed.rows_affected() != 1 {
                return Ok((txn, false));
            }
            txn.execute_raw(Statement::from_sql_and_values(DbBackend::Sqlite,
                "DELETE FROM sandbox_labels WHERE sandbox_id = ?", [owner.sandbox_id.into()])).await?;
            if !indexed_labels.is_empty() {
                use microsandbox_db::entity::sandbox_label;
                sandbox_label::Entity::insert_many(indexed_labels.into_iter().map(|(key, value)| sandbox_label::ActiveModel {
                    sandbox_id: Set(owner.sandbox_id), key: Set(key), value: Set(value),
                })).exec(&txn).await?;
            }
            Ok((txn, true))
        }
    }).await;
    if !matches!(changed, Ok(true))
        && let Some((guest, _, gate)) = &guest_update
    {
        // A failed catalog transaction never sends a guest mutation. A failed
        // commit may have an uncertain disposition, so reopen exec admission
        // only when the prior active configuration is still visible.
        let unchanged = match &changed {
            Ok(false) => true,
            Err(_) => {
                db.query_one_raw(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "SELECT active_config FROM sandbox WHERE id = ?",
                    [owner.sandbox_id.into()],
                ))
                .await
                .ok()
                .flatten()
                .and_then(|row| row.try_get::<String>("", "active_config").ok())
                .as_deref()
                    == Some(before.as_str())
            }
            Ok(true) => unreachable!("successful commit bypasses catalog failure"),
        };
        #[cfg(feature = "net")]
        if let Some(install) = &mut prepared {
            if let Err(error) = install.rollback_trust().await {
                gate.release();
                return Err(error);
            }
            if unchanged {
                let _ = journal.confirm(prior_source);
            }
        }
        guest.set_exec_defaults_pending(!unchanged);
        gate.release();
        if !unchanged {
            return Err(error(
                "configuration_outcome_unknown",
                "exec defaults catalog outcome is unconfirmed; restart the sandbox",
            ));
        }
    }
    let changed = changed.map_err(|_| {
        error(
            "configuration_outcome_unknown",
            "label catalog transaction failed; outcome uncertain; runtime remains running",
        )
    })?;
    if !changed {
        return Err(error(
            "configuration_not_applied",
            "active run changed before label publication",
        ));
    }
    #[cfg(feature = "net")]
    if let Some(install) = prepared
        && let Err(error) = install.publish()
    {
        // Keep new execs blocked on unconfirmed defaults, but allow existing streams to drain.
        if let Some((_, _, gate)) = &guest_update {
            gate.release();
        }
        return Err(error);
    }
    if let Some((guest, message, gate)) = guest_update {
        // Catalog writes are complete. The runtime settles the guest even if the
        // SDK disconnects or a response arrives after the control deadline.
        let guest = Arc::clone(guest);
        let settlement = tokio::spawn(async move {
            send_guest_exec_defaults(&guest, message).await?;
            guest.set_exec_defaults_pending(false);
            Ok::<_, ()>(())
        });
        let applied = tokio::time::timeout(EXEC_DEFAULTS_TIMEOUT, settlement).await;
        // Existing streams and other guest I/O can proceed. The relay still
        // refuses new execs until the committed defaults have been confirmed.
        gate.release();
        if !matches!(applied, Ok(Ok(Ok(())))) {
            return Err(error(
                "configuration_outcome_unknown",
                "exec defaults were saved but guest application is unconfirmed; restart if new commands remain unavailable",
            ));
        }
    }
    confirm(journal, known.then_some(after)).map_err(|_| {
        error(
            "configuration_outcome_unknown",
            "labels applied but durable confirmation failed; runtime remains running",
        )
    })?;
    Ok(())
}

fn guest_exec_defaults_request(
    active: &serde_json::Map<String, Value>,
    update: &ExecDefaultsUpdate,
) -> Option<ExecDefaultsUpdateRequest> {
    let environment = active.get("env").and_then(Value::as_array);
    let secrets = active
        .get("network")
        .filter(|network| network.get("enabled").and_then(Value::as_bool) == Some(true))
        .and_then(|network| network.pointer("/secrets/secrets"))
        .and_then(Value::as_array);

    let mut request = ExecDefaultsUpdateRequest {
        env_set: update
            .env_set
            .iter()
            .map(|var| format!("{}={}", var.key, var.value))
            .collect(),
        cwd: match &update.workdir {
            Some(WorkdirUpdate::Set { path }) => Some(path.clone()),
            _ => None,
        },
        clear_cwd: matches!(update.workdir, Some(WorkdirUpdate::Clear)),
        ..Default::default()
    };
    for key in &update.env_remove {
        if !environment.is_some_and(|env| {
            env.iter()
                .any(|entry| entry.get("key").and_then(Value::as_str) == Some(key))
        }) || request.env_remove.contains(key)
        {
            continue;
        }
        let placeholder = secrets
            .and_then(|entries| {
                entries
                    .iter()
                    .rev()
                    .find(|entry| entry.get("env_var").and_then(Value::as_str) == Some(key))
            })
            .and_then(|entry| entry.get("placeholder"))
            .and_then(Value::as_str);
        if let Some(placeholder) = placeholder {
            let assignment = format!("{key}={placeholder}");
            if !request.env_set.contains(&assignment) {
                request.env_set.push(assignment);
            }
        } else {
            request.env_remove.push(key.clone());
        }
    }
    (request != ExecDefaultsUpdateRequest::default()).then_some(request)
}

fn guest_exec_defaults_message(
    request: &ExecDefaultsUpdateRequest,
) -> Result<Message, ControlError> {
    let message = Message::with_payload(
        MessageType::ExecDefaultsUpdate,
        WORKLOAD_CONTROL_ID,
        request,
    )
    .map_err(|_| error("invalid_request", "cannot encode guest exec default update"))?;
    codec::encode_to_buf(&message, &mut Vec::new()).map_err(|_| {
        error(
            "invalid_request",
            "guest exec default update exceeds the frame limit",
        )
    })?;
    Ok(message)
}

async fn send_guest_exec_defaults(guest: &WorkloadControl, message: Message) -> Result<(), ()> {
    let reply = guest.request(message, "").await.map_err(|_| ())?;
    if reply.t != MessageType::ExecDefaultsUpdated {
        return Err(());
    }
    reply.payload::<ExecDefaultsUpdated>().map_err(|_| ())?;
    Ok(())
}

fn validate_exec_defaults_update(update: &ExecDefaultsUpdate) -> Result<(), ControlError> {
    let mut seen = HashSet::with_capacity(update.env_set.len());
    for var in &update.env_set {
        if var.key.is_empty()
            || var.key.contains('=')
            || var.key.contains('\0')
            || var.value.contains('\0')
            || update.env_remove.contains(&var.key)
            || !seen.insert(var.key.as_str())
        {
            return Err(error("invalid_request", "invalid exec default update"));
        }
    }
    if update
        .env_remove
        .iter()
        .any(|key| key.is_empty() || key.contains('=') || key.contains('\0'))
    {
        return Err(error("invalid_request", "invalid exec default update"));
    }
    if let Some(WorkdirUpdate::Set { path }) = &update.workdir
        && (path.is_empty() || !path.starts_with('/') || path.contains('\0'))
    {
        return Err(error("invalid_request", "invalid exec default workdir"));
    }
    Ok(())
}

fn validate_desired_exec_defaults(
    desired: &serde_json::Map<String, Value>,
    update: &ExecDefaultsUpdate,
) -> Result<(), ControlError> {
    if !update.env_set.is_empty() || !update.env_remove.is_empty() {
        let desired_env: Vec<EnvVar> = match desired.get("env") {
            Some(Value::Null) | None => Vec::new(),
            Some(value) => serde_json::from_value(value.clone())
                .map_err(|_| error("invalid_request", "invalid desired environment"))?,
        };
        if update.env_set.iter().any(|var| {
            desired_env
                .iter()
                .rev()
                .find(|entry| entry.key == var.key)
                .map(|entry| entry.value.as_str())
                != Some(var.value.as_str())
        }) || update
            .env_remove
            .iter()
            .any(|key| desired_env.iter().any(|entry| entry.key == *key))
        {
            return Err(error(
                "invalid_request",
                "desired environment does not match exec default update",
            ));
        }
    }
    if let Some(workdir) = &update.workdir {
        let desired_workdir = desired
            .get("runtime")
            .and_then(Value::as_object)
            .and_then(|runtime| runtime.get("workdir"));
        let matches = match workdir {
            WorkdirUpdate::Set { path } => {
                desired_workdir.and_then(Value::as_str) == Some(path.as_str())
            }
            WorkdirUpdate::Clear => desired_workdir.is_none_or(Value::is_null),
        };
        if !matches {
            return Err(error(
                "invalid_request",
                "desired workdir does not match exec default update",
            ));
        }
    }
    Ok(())
}

fn apply_exec_defaults_to_active(
    active: &mut serde_json::Map<String, Value>,
    update: &ExecDefaultsUpdate,
) -> Result<(), ControlError> {
    if !update.env_set.is_empty() || !update.env_remove.is_empty() {
        let mut environment: Vec<EnvVar> = match active.get("env") {
            Some(Value::Null) | None => Vec::new(),
            Some(value) => serde_json::from_value(value.clone())
                .map_err(|_| error("configuration_not_applied", "invalid active environment"))?,
        };
        for var in &update.env_set {
            upsert_last_env_var(&mut environment, var);
        }
        environment.retain(|entry| !update.env_remove.contains(&entry.key));
        prune_stale_env_provenance(active, &environment);
        let encoded = serde_json::to_value(environment).map_err(|_| {
            error(
                "configuration_not_applied",
                "cannot encode active environment",
            )
        })?;
        active.insert("env".into(), encoded);
    }
    if let Some(workdir) = &update.workdir {
        let runtime = active
            .entry("runtime")
            .or_insert_with(|| serde_json::json!({}))
            .as_object_mut()
            .ok_or_else(|| {
                error(
                    "configuration_not_applied",
                    "invalid active runtime options",
                )
            })?;
        let value = match workdir {
            WorkdirUpdate::Set { path } => Value::String(path.clone()),
            WorkdirUpdate::Clear => Value::Null,
        };
        runtime.insert("workdir".into(), value);
    }
    Ok(())
}

fn upsert_last_env_var(environment: &mut Vec<EnvVar>, var: &EnvVar) {
    let Some(last) = environment.iter().rposition(|entry| entry.key == var.key) else {
        environment.push(var.clone());
        return;
    };
    if environment[last].value == var.value {
        return;
    }
    let mut rest = environment.split_off(last);
    rest[0].value = var.value.clone();
    environment.retain(|entry| entry.key != var.key);
    environment.append(&mut rest);
}

fn prune_stale_env_provenance(active: &mut serde_json::Map<String, Value>, environment: &[EnvVar]) {
    let Some(provenance_env) = active
        .get_mut("environment_provenance")
        .and_then(Value::as_object_mut)
        .and_then(|provenance| provenance.get_mut("env"))
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let current: BTreeMap<&str, &str> = environment
        .iter()
        .map(|entry| (entry.key.as_str(), entry.value.as_str()))
        .collect();
    provenance_env.retain(|key, entry| {
        let Some(value) = current.get(key.as_str()) else {
            return false;
        };
        let expected = serde_json::json!(Sha256::digest(value.as_bytes()).as_slice());
        entry.get("digest") == Some(&expected)
    });
}

fn error(code: &str, message: &str) -> ControlError {
    let mut error = ControlError::rejected(code, message);
    if code == "configuration_outcome_unknown" {
        error.effect = ErrorEffect::Unknown;
    }
    error
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
#[path = "labels_tests.rs"]
mod tests;
