//! Typed recording of guest secret-binding names for jailed supervised runs.
//!
//! Only the ordered guest environment variable names are persisted in `supervisor_run`,
//! never host credential references, inline values, or runtime-supplied paths.

use sea_orm::{ConnectionTrait, DbBackend, DbErr, Statement};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Extract the ordered guest secret `env_var` names from a serialized `active_config`.
///
/// Returns `None` when the JSON is malformed or has an incomplete/invalid `network` section
/// (unknown state is distinct from an empty binding list `[]`).
pub fn extract_binding_names_json(active_config_json: &str) -> Option<String> {
    let root: serde_json::Value = serde_json::from_str(active_config_json).ok()?;
    let network = root.as_object()?.get("network")?.as_object()?;
    let secrets_container = match network.get("secrets") {
        None | Some(serde_json::Value::Null) => return Some("[]".to_string()),
        Some(value) => value.as_object()?,
    };
    let entries = secrets_container.get("secrets")?.as_array()?;
    let mut names = Vec::with_capacity(entries.len());
    for entry in entries {
        let env_var = entry.as_object()?.get("env_var")?.as_str()?;
        names.push(env_var);
    }
    serde_json::to_string(&names).ok()
}

/// Record the active secret-binding inventory for the latest non-terminal jailed run of
/// `sandbox_id`, incrementing `jail_binding_generation`.
///
/// Direct sandboxes, unjailed runs, and schemas predating `jail_binding_generation` are no-ops.
pub async fn record_for_sandbox<C: ConnectionTrait>(
    db: &C,
    sandbox_id: i32,
    active_config_json: &str,
) -> Result<(), DbErr> {
    if !crate::catalog::has_column(db, "supervisor_run", "jail_binding_generation").await? {
        return Ok(());
    }
    let binding_names = extract_binding_names_json(active_config_json);
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "UPDATE supervisor_run \
         SET jail_binding_generation = jail_binding_generation + 1, \
             jail_binding_names = ? \
         WHERE run_id = (SELECT max(id) FROM run WHERE sandbox_id = ?) \
           AND sandbox_lineage_id = ( \
               SELECT sandbox_lineage_id FROM sandbox_local_control \
               WHERE sandbox_id = ? \
                 AND preferred_control_mode = 'supervised' \
                 AND isolation_profile = 'linux-jail-v1' \
           ) \
           AND jail_plan_digest IS NOT NULL \
           AND terminal_at IS NULL",
        [binding_names.into(), sandbox_id.into(), sandbox_id.into()],
    ))
    .await?;
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_binding_names_preserves_order_and_rejects_malformed_network() {
        let with_secrets = serde_json::json!({
            "network": {
                "secrets": {
                    "secrets": [
                        {"env_var": "GUEST_B", "source": {"env": "HOST_ONLY"}},
                        {"env_var": "GUEST_A", "value": "inline-test"}
                    ]
                }
            }
        });
        assert_eq!(
            extract_binding_names_json(&with_secrets.to_string()).as_deref(),
            Some(r#"["GUEST_B","GUEST_A"]"#)
        );
        assert_eq!(
            extract_binding_names_json(r#"{"network":{}}"#).as_deref(),
            Some("[]")
        );
        assert_eq!(
            extract_binding_names_json(r#"{"network":{"secrets":null}}"#).as_deref(),
            Some("[]")
        );
        for invalid in [
            "not json",
            "[]",
            "{}",
            r#"{"network":123}"#,
            r#"{"network":{"secrets":{}}}"#,
            r#"{"network":{"secrets":{"secrets":[123]}}}"#,
            r#"{"network":{"secrets":{"secrets":[{"env_var":123}]}}}"#,
        ] {
            assert_eq!(extract_binding_names_json(invalid), None, "{invalid}");
        }
    }
}
