//! Finish an already-activated supervised create after its original host coordinator dies.
//! No resource preparation, workload execution, registry access or secret resolution is replayed.

use std::time::Duration;

use microsandbox_db::entity::sandbox;
use microsandbox_protocol::fs::{FsOp, FsRequest, FsResponse, FsResponseData};
use microsandbox_protocol::message::MessageType;
use microsandbox_runtime::supervised_host::HostRunWitness;
use sea_orm::{ColumnTrait, ConnectionTrait, DatabaseBackend, EntityTrait, QueryFilter, Statement};

use super::super::{LocalContext, creation};
use crate::agent::AgentClient;
use crate::sandbox::{SandboxConfig, SandboxStatus};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Resume only the read-only validation and catalog publication of one prepared create.
    /// A ready runtime is not itself proof of successful creation. Any uncertain identity,
    /// validation failure or cancellation retains the incomplete creation and its resources.
    #[doc(hidden)]
    pub async fn recover_prepared_supervised_creation(
        &self,
        name: &str,
        lineage: [u8; 16],
    ) -> MicrosandboxResult<bool> {
        tokio::time::timeout(super::create::AGENT_RELAY_READY_TIMEOUT, async {
            let pools = self.db().await?;
            microsandbox_runtime::supervised_host::reconcile_host_runs(pools.write())
                .await
                .map_err(runtime_error)?;
            let _transition =
                Self::acquire_sandbox_transition_guard(&self.config().run_dir(), name).await?;
            let Some(model) = sandbox::Entity::find()
                .filter(sandbox::Column::Name.eq(name))
                .one(pools.write())
                .await?
            else {
                return Ok(false);
            };
            let state = pools
                .write()
                .query_one_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "SELECT creation_state FROM sandbox WHERE id = ?",
                    [model.id.into()],
                ))
                .await?
                .ok_or_else(|| invalid("prepared creation disappeared"))?
                .try_get::<Option<String>>("", "creation_state")?;
            if state.is_none() {
                return Ok(false);
            }
            require_prepared(state.as_deref(), model.status)?;
            let witness = HostRunWitness::select(pools.write(), model.id, name, lineage)
                .await
                .map_err(runtime_error)?;
            // The host service's first poll can race recovery. Authenticate the already-created
            // staged listener ourselves under the same transition exclusion; never cold boot.
            let revision = loop {
                match witness.publish_ready(pools.write()).await {
                    Ok(revision) => break revision,
                    Err(microsandbox_runtime::RuntimeError::Io(error))
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await
                    }
                    Err(error) => return Err(runtime_error(error)),
                }
            };
            let state = crate::supervisor::scan_supervised_runtime_state(self, name,
                microsandbox_protocol::supervisor::SandboxLineageId(lineage),
                microsandbox_protocol::supervisor::RuntimeBootId(witness.boot()))?;
            if state.journal.records.last().map(|record| record.runtime_revision).unwrap_or(0) != revision {
                return Err(invalid("prepared runtime journal differs from authenticated control revision"));
            }
            witness.verify_agent_endpoint().map_err(runtime_error)?;
            let stream = tokio::net::UnixStream::connect(witness.agent_endpoint()).await?;
            if stream.peer_cred()?.pid() != Some(witness.pid() as i32) {
                return Err(invalid(
                    "prepared agent peer differs from the admitted process",
                ));
            }
            let client = AgentClient::connect_stream_with_timeout(
                stream,
                super::create::AGENT_RELAY_READY_TIMEOUT,
            )
            .await?;
            witness
                .verify_catalog(pools.write())
                .await
                .map_err(runtime_error)?;

            let construction = SandboxConfig::from_stored(
                &model.config,
                model.caller_config_overrides.as_deref(),
            )?;
            let mut active = match &model.active_config {
                Some(config) => serde_json::from_str::<SandboxConfig>(config)?,
                None => construction.clone(),
            };
            if active.spec.name != name || construction.spec.name != name {
                return Err(invalid(
                    "prepared configuration identity differs from its catalog owner",
                ));
            }
            if construction.checkpoint_restore.is_some() {
                // Existing active_config can already contain captured targets from the first
                // creator. Validate against original construction geometry, not those targets.
                let mut restored = construction.clone();
                self.restore_requested_resources(&mut restored).await?;
                active.spec.resources.cpus = restored.spec.resources.cpus;
                active.spec.resources.memory_mib = restored.spec.resources.memory_mib;
            }
            if let Some(workdir) = active.spec.runtime.workdir.as_deref() {
                validate_workdir(&client, workdir).await?;
            }
            client.close().await;
            witness
                .verify_catalog(pools.write())
                .await
                .map_err(runtime_error)?;

            // Normal create persisted the immutable OCI pin together with prepared config,
            // before activation. Keep that ownership intact: no tag lookup or registry I/O.
            let active_json = serde_json::to_string(&active.clone_for_persistence())?;
            pools
                .write()
                .transaction(|transaction| {
                    let witness = &witness;
                    let model = &model;
                    let construction = &construction;
                    let active = &active;
                    let active_json = active_json.clone();
                    async move {
                        witness
                            .verify_catalog(&transaction)
                            .await
                            .map_err(runtime_error)?;
                        // Reject concurrent desired edits instead of labelling those values as
                        // the active boot. They remain durable for a later explicit operation.
                        let changed = transaction.execute_raw(Statement::from_sql_and_values(
                            DatabaseBackend::Sqlite,
                            "UPDATE sandbox SET active_config = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'Starting' AND creation_state = 'prepared' AND config = ? AND active_config IS ?",
                            [active_json.clone().into(), model.id.into(), model.config.clone().into(), model.active_config.clone().into()],
                        )).await?;
                        if changed.rows_affected() != 1 { return Err(invalid("prepared creation configuration changed during recovery")); }
                        microsandbox_db::jailed_bindings::record_for_sandbox(
                            &transaction,
                            model.id,
                            &active_json,
                        )
                        .await?;
                        if construction.checkpoint_restore.is_some() {
                            Self::complete_sandbox_restore_in(&transaction, model.id, construction, active).await?;
                        }
                        creation::complete_in(&transaction, model.id, SandboxStatus::Running)
                            .await?;
                        Ok::<_, MicrosandboxError>((transaction, ()))
                    }
                })
                .await?;
            if let Some(restore) = &construction.checkpoint_restore {
                let expected = self.sandboxes_dir().join(name).join(".checkpoint-restore");
                if restore.closure == expected {
                    if let Err(error) = crate::sandbox::remove_dir_if_exists(&expected) {
                        tracing::warn!(%error, "retaining consumed child-owned restore closure after recovery");
                    }
                } else {
                    tracing::warn!(sandbox = name, "retaining restore closure outside expected child-owned cleanup path");
                }
            }
            Ok(true)
        })
        .await
        .map_err(|_| {
            invalid("startup recovery deadline expired before creation validation completed")
        })?
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn require_prepared(state: Option<&str>, status: SandboxStatus) -> MicrosandboxResult<()> {
    if state != Some("prepared") || status != SandboxStatus::Starting {
        return Err(invalid("creation is not an activated prepared candidate"));
    }
    Ok(())
}

async fn validate_workdir(client: &AgentClient, path: &str) -> MicrosandboxResult<()> {
    let message = client
        .request(
            MessageType::FsRequest,
            &FsRequest {
                op: FsOp::Stat {
                    path: path.to_owned(),
                    follow_symlink: true,
                },
                bulk: None,
            },
        )
        .await
        .map_err(|error| {
            MicrosandboxError::InvalidConfig(format!(
                "could not validate workdir in guest {path:?}: {error}"
            ))
        })?;
    if message.t != MessageType::FsResponse {
        return Err(invalid(
            "prepared workdir validation returned an unexpected response",
        ));
    }
    let response: FsResponse = message.payload()?;
    validate_workdir_response(path, response)
}

fn validate_workdir_response(path: &str, response: FsResponse) -> MicrosandboxResult<()> {
    if response.ok
        && matches!(response.data, Some(FsResponseData::Stat(ref info)) if info.kind == "dir")
    {
        Ok(())
    } else {
        Err(MicrosandboxError::InvalidConfig(format!(
            "workdir is not a validated directory in guest: {path}; {}",
            response
                .error
                .unwrap_or_else(|| "unexpected metadata".into())
        )))
    }
}

fn invalid(message: &str) -> MicrosandboxError {
    MicrosandboxError::Runtime(message.into())
}

fn runtime_error(error: microsandbox_runtime::RuntimeError) -> MicrosandboxError {
    MicrosandboxError::Runtime(error.to_string())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ActiveModelTrait, Set};

    #[tokio::test]
    async fn preparing_catalog_is_retained_without_contacting_a_runtime() {
        let root = tempfile::tempdir().unwrap();
        let backend = crate::test_support::local_backend(crate::config::GlobalConfig {
            home: Some(root.path().to_path_buf()),
            ..Default::default()
        });
        let pools = backend.db().await.unwrap();
        let mut config = SandboxConfig::default();
        config.spec.name = "recover-preparing".into();
        let row = sandbox::ActiveModel {
            name: Set(config.spec.name.clone()),
            config: Set(serde_json::to_string(&config).unwrap()),
            status: Set(SandboxStatus::Starting),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        pools
            .write()
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "UPDATE sandbox SET creation_state = 'preparing' WHERE id = ?",
                [row.id.into()],
            ))
            .await
            .unwrap();
        assert!(
            backend
                .recover_prepared_supervised_creation(&config.spec.name, [1; 16])
                .await
                .is_err()
        );
        let state = pools
            .write()
            .query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT creation_state, status FROM sandbox WHERE id = ?",
                [row.id.into()],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            state.try_get::<String>("", "creation_state").unwrap(),
            "preparing"
        );
        assert_eq!(state.try_get::<String>("", "status").unwrap(), "Starting");
    }

    #[test]
    fn only_prepared_starting_creation_can_resume() {
        assert!(require_prepared(Some("prepared"), SandboxStatus::Starting).is_ok());
        assert!(require_prepared(Some("preparing"), SandboxStatus::Starting).is_err());
        assert!(require_prepared(None, SandboxStatus::Starting).is_err());
        assert!(require_prepared(Some("prepared"), SandboxStatus::Running).is_err());
    }

    #[test]
    fn workdir_failure_never_becomes_creation_success() {
        let info = microsandbox_protocol::fs::FsEntryInfo {
            path: "/work".into(),
            kind: "dir".into(),
            size: 0,
            mode: 0o755,
            modified: None,
            uid: 0,
            gid: 0,
            atime: None,
            mtime: None,
        };
        assert!(
            validate_workdir_response(
                "/work",
                FsResponse {
                    ok: true,
                    error: None,
                    data: Some(FsResponseData::Stat(info.clone()))
                }
            )
            .is_ok()
        );
        let mut file = info;
        file.kind = "file".into();
        assert!(
            validate_workdir_response(
                "/work",
                FsResponse {
                    ok: true,
                    error: None,
                    data: Some(FsResponseData::Stat(file))
                }
            )
            .is_err()
        );
        assert!(
            validate_workdir_response(
                "/work",
                FsResponse {
                    ok: false,
                    error: Some("denied".into()),
                    data: None
                }
            )
            .is_err()
        );
    }
}
