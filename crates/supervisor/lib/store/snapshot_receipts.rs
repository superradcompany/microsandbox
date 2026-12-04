//! Capture host-selected binding references, never credential material or a runtime-selected file.

use std::collections::HashSet;

use sea_orm::ConnectionTrait;

use super::{
    ClaimedOperation, SupervisorServiceError, SupervisorServiceResult, SupervisorStore, statement,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Identity and binding inventory observed before taking the cut. Compare again at publication.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct BindingCut {
    run: i32,
    boot: Vec<u8>,
    generation: i64,
    names: String,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SupervisorStore {
    pub(crate) async fn begin_snapshot_bindings(
        &self,
        operation: &ClaimedOperation,
    ) -> SupervisorServiceResult<Option<BindingCut>> {
        select_cut(&self.read, operation).await
    }

    pub(crate) async fn finish_snapshot_bindings(
        &self,
        operation: &ClaimedOperation,
        before: Option<BindingCut>,
        digest: &str,
    ) -> SupervisorServiceResult<()> {
        let Some(before) = before else { return Ok(()) };
        if !digest.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
            return Err(conflict());
        }
        self.write.transaction(|tx| { let before = &before; async move {
            if select_cut(&tx, operation).await?.as_ref() != Some(before) { return Err(conflict()); }
            let result = tx.execute_raw(statement(
                "INSERT INTO supervisor_jailed_snapshot_receipt (operation_id,descriptor_digest,sandbox_lineage_id,run_id,runtime_boot_id,binding_generation,binding_names) VALUES (?,?,?,?,?,?,?)",
                vec![operation.operation_id.0.to_vec().into(),digest.into(),operation.sandbox_lineage_id.0.to_vec().into(),before.run.into(), before.boot.clone().into(),before.generation.into(),before.names.clone().into()],
            )).await?;
            if result.rows_affected()!=1 { return Err(conflict()); }
            Ok((tx, ()))
        }}).await
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn conflict() -> SupervisorServiceError {
    SupervisorServiceError::Conflict(
        "snapshot source has no matching confirmed binding inventory".into(),
    )
}

async fn select_cut(
    db: &impl ConnectionTrait,
    op: &ClaimedOperation,
) -> SupervisorServiceResult<Option<BindingCut>> {
    // A removed or replaced row is not an unjailed source. Old receipts must not become current
    // by filtering away a newer, not-yet-ready boot. Both reads require the same issued effect.
    let row = db.query_one_raw(statement(
        "SELECT c.isolation_profile,sr.run_id,sr.runtime_boot_id,sr.jail_binding_generation,sr.jail_binding_names,
         sr.jail_limits_applied IS NOT NULL AND sr.jail_plan_digest IS NOT NULL AS ready, sr.terminal_at IS NULL AS live
         FROM supervisor_operation o JOIN supervisor_effect e ON e.operation_id=o.operation_id
         JOIN sandbox_local_control c ON c.sandbox_lineage_id=o.sandbox_lineage_id
         LEFT JOIN supervisor_run sr ON sr.sandbox_lineage_id=c.sandbox_lineage_id AND sr.run_id=(SELECT max(id) FROM run WHERE sandbox_id=c.sandbox_id)
         WHERE o.operation_id=? AND e.effect_id=? AND e.state='issued' AND o.lifecycle='running'
         AND o.kind IN ('snapshot.create', 'snapshot.create_archive') AND c.sandbox_lineage_id=? AND c.preferred_control_mode='supervised'",
        vec![op.operation_id.0.to_vec().into(),op.effect_id.clone().into(),op.sandbox_lineage_id.0.to_vec().into()]
    )).await?.ok_or_else(conflict)?;
    match row.try_get::<String>("", "isolation_profile")?.as_str() {
        "none" => return Ok(None),
        "linux-jail-v1" => (),
        _ => return Err(conflict()),
    }
    let boot: Option<Vec<u8>> = row.try_get("", "runtime_boot_id")?;
    let boot = boot.filter(|b| b.len() == 16).ok_or_else(conflict)?;
    let live: bool = row.try_get("", "live")?;
    if !row.try_get::<bool>("", "ready")?
        || op
            .target_runtime_boot_id
            .is_some_and(|expected| expected.0[..] != boot[..])
        || (live && op.target_runtime_boot_id.is_none())
    {
        return Err(conflict());
    }
    let names: String = row
        .try_get::<Option<String>>("", "jail_binding_names")?
        .ok_or_else(conflict)?;
    let generation: i64 = row.try_get("", "jail_binding_generation")?;
    if generation <= 0
        || names.len() > microsandbox_types::snapshot::saved_config::MAX_SAVED_CONFIG_BYTES
    {
        return Err(conflict());
    }
    let entries: Vec<String> = serde_json::from_str(&names).map_err(|_| conflict())?;
    let mut seen = HashSet::new();
    if entries.len() > microsandbox_types::snapshot::saved_config::MAX_SAVED_CONFIG_ENTRIES
        || entries
            .iter()
            .any(|n| n.is_empty() || n.contains(['\0', '=']) || !seen.insert(n))
    {
        return Err(conflict());
    }
    Ok(Some(BindingCut {
        run: row.try_get("", "run_id")?,
        boot,
        generation,
        names,
    }))
}
