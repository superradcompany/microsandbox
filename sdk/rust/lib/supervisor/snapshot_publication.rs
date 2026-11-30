//! Host-only barrier between finalizing a jailed descriptor and exposing its group or archive.

use std::future::Future;
use std::sync::Arc;

use crate::{MicrosandboxError, MicrosandboxResult};
use futures::future::BoxFuture;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

type Sealer = Arc<dyn Fn(String) -> BoxFuture<'static, MicrosandboxResult<()>> + Send + Sync>;

tokio::task_local! { static SEAL: Sealer; }

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Scope a host catalog writer to one capture. No runtime handle or callback crosses the jail.
#[doc(hidden)]
pub async fn with_snapshot_sealer<T, F, R>(seal: F, capture: impl Future<Output = T>) -> T
where
    F: Fn(String) -> R + Send + Sync + 'static,
    R: Future<Output = MicrosandboxResult<()>> + Send + 'static,
{
    SEAL.scope(Arc::new(move |digest| Box::pin(seal(digest))), capture)
        .await
}

pub(crate) async fn seal_before_publication(digest: &str) -> MicrosandboxResult<()> {
    if super::jailed_effect_identity().is_none() {
        return Ok(());
    }
    // Run before any detached publisher: Tokio does not inherit task-local scope across spawn.
    let seal = SEAL.try_with(Arc::clone).map_err(|_| {
        MicrosandboxError::SnapshotIntegrity(
            "jailed snapshot requires a supervisor publication receipt".into(),
        )
    })?;
    seal(digest.to_owned()).await
}

/// Look up the actual opened descriptor, never a caller-supplied digest or a mutable label.
/// A legacy/direct artifact has no host receipt; its normal restore validation still applies.
pub(crate) async fn verify_local_snapshot_bindings(
    local: &crate::LocalContext,
    config: &crate::SandboxConfig,
    digest: &str,
) -> MicrosandboxResult<()> {
    if super::jailed_effect_identity().is_none() {
        return Ok(());
    }
    let rows = local.db().await?.read().query_all_raw(Statement::from_sql_and_values(
        DatabaseBackend::Sqlite,
        "SELECT DISTINCT binding_names FROM supervisor_jailed_snapshot_receipt WHERE descriptor_digest=? LIMIT 2",
        [digest.into()],
    )).await?;
    if rows.is_empty() {
        return Ok(());
    }
    let invalid = || {
        MicrosandboxError::SnapshotIntegrity(
            "invalid or ambiguous jailed snapshot binding receipt".into(),
        )
    };
    if rows.len() != 1 {
        return Err(invalid());
    }
    let encoded: String = rows[0].try_get("", "binding_names")?;
    if encoded.len() > microsandbox_types::snapshot::saved_config::MAX_SAVED_CONFIG_BYTES {
        return Err(invalid());
    }
    let expected: Vec<String> = serde_json::from_str(&encoded).map_err(|_| invalid())?;
    if expected.len() > microsandbox_types::snapshot::saved_config::MAX_SAVED_CONFIG_ENTRIES {
        return Err(invalid());
    }
    let mut remaining = std::collections::HashSet::new();
    for name in &expected {
        if name.is_empty() || name.contains(['\0', '=']) || !remaining.insert(name.as_str()) {
            return Err(invalid());
        }
    }
    // Only explicit destination inputs satisfy the cut, not a duplicated source value or
    // a host environment lookup initiated by a name from the receipt.
    let supplied = config
        .caller_config_overrides
        .as_ref()
        .and_then(|p| p.spec.network.secrets.as_ref())
        .and_then(|p| p.get_secrets())
        .into_iter()
        .flatten();
    for (i, entry) in supplied.enumerate() {
        if entry.validate(i).is_ok() && (entry.source.is_some() || !entry.value.is_empty()) {
            remaining.remove(entry.env_var.as_str());
        }
    }
    if !remaining.is_empty() {
        return Err(MicrosandboxError::InvalidConfig(
            "jailed snapshot restore requires explicit destination secret bindings".into(),
        ));
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::{SupervisorRuntimeIsolation, with_effect_scope_for_isolation};

    #[tokio::test]
    async fn jailed_publication_and_restore_require_host_evidence_and_destination_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(dir.path())
            .build()
            .unwrap();
        let digest = format!("sha256:{}", "a1".repeat(32));
        let mut config = crate::SandboxConfig::default();
        local.db().await.unwrap().write().execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite, "INSERT INTO supervisor_jailed_snapshot_receipt VALUES (zeroblob(16),?,zeroblob(16),1,zeroblob(16),1,'[\"GUEST\"]')",
            [digest.clone().into()])).await.unwrap();
        // Direct consumers do not acquire a supervisor publication or restore dependency.
        seal_before_publication(&digest).await.unwrap();
        verify_local_snapshot_bindings(&local, &config, &digest)
            .await
            .unwrap();
        with_effect_scope_for_isolation([1;16],vec![2;16],[3;16],SupervisorRuntimeIsolation::LinuxJailV1(Default::default()),async {
            assert!(seal_before_publication(&digest).await.is_err());
            assert!(with_snapshot_sealer(|_|async {Err(MicrosandboxError::Runtime("receipt write failed".into()))},seal_before_publication(&digest)).await.is_err());
            assert!(verify_local_snapshot_bindings(&local,&config,&digest).await.is_err());
            let destination = serde_json::from_value(serde_json::json!({"env_var":"GUEST","placeholder":"DEST_PLACEHOLDER","value":"test-only","allowed_hosts":["any"]})).unwrap();
            let mut caller = crate::SandboxConfigPatch::default();
            caller.spec.network.secrets = Some(microsandbox_types::SecretsConfigPatch::new().secrets(vec![destination]));
            config.caller_config_overrides=Some(Box::new(caller));
            verify_local_snapshot_bindings(&local,&config,&digest).await.unwrap();
        }).await;
    }
}
