//! Add durable supervisor ownership, replay, operation, effect, and event records.

use sea_orm_migration::{
    prelude::*,
    sea_orm::{DatabaseBackend, Statement},
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(DeriveMigrationName)]
pub struct Migration;

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE TABLE supervisor_catalog (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    catalog_revision BIGINT NOT NULL DEFAULT 0,
                    oldest_catalog_revision BIGINT NOT NULL DEFAULT 0,
                    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                INSERT INTO supervisor_catalog (singleton) VALUES (1);

                CREATE TABLE sandbox_local_control (
                    sandbox_lineage_id BLOB PRIMARY KEY,
                    sandbox_id INTEGER UNIQUE REFERENCES sandbox(id) ON DELETE SET NULL,
                    sandbox_name TEXT NOT NULL UNIQUE,
                    preferred_control_mode TEXT NOT NULL DEFAULT 'direct' CHECK (preferred_control_mode IN ('direct', 'supervised')),
                    desired_lifecycle TEXT NOT NULL DEFAULT 'stopped' CHECK (desired_lifecycle IN ('running', 'stopped', 'absent')),
                    observed_lifecycle TEXT NOT NULL DEFAULT 'stopped' CHECK (observed_lifecycle IN ('absent', 'creating', 'starting', 'running', 'paused', 'stopping', 'stopped', 'recovering', 'failed', 'uncertain', 'removing')),
                    intent_revision BIGINT NOT NULL DEFAULT 0,
                    desired_config_generation BIGINT NOT NULL DEFAULT 0,
                    isolation_profile TEXT NOT NULL DEFAULT 'none',
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                INSERT INTO sandbox_local_control (sandbox_lineage_id, sandbox_id, sandbox_name, desired_lifecycle, observed_lifecycle)
                    SELECT randomblob(16), id, name, CASE WHEN status IN ('Starting', 'Running', 'Paused', 'Draining') THEN 'running' ELSE 'stopped' END, CASE status WHEN 'Starting' THEN 'starting' WHEN 'Running' THEN 'running' WHEN 'Paused' THEN 'paused' WHEN 'Draining' THEN 'stopping' WHEN 'Crashed' THEN 'failed' ELSE 'stopped' END
                    FROM sandbox;

                CREATE TRIGGER insert_direct_local_control_after_sandbox
                AFTER INSERT ON sandbox
                WHEN NOT EXISTS (SELECT 1 FROM sandbox_local_control WHERE sandbox_name = NEW.name)
                BEGIN
                    INSERT INTO sandbox_local_control (sandbox_lineage_id, sandbox_id, sandbox_name, preferred_control_mode, desired_lifecycle, observed_lifecycle)
                    VALUES (
                        randomblob(16),
                        NEW.id,
                        NEW.name,
                        'direct',
                        CASE WHEN NEW.status IN ('Starting', 'Running', 'Paused', 'Draining') THEN 'running' ELSE 'stopped' END,
                        CASE NEW.status WHEN 'Starting' THEN 'starting' WHEN 'Running' THEN 'running' WHEN 'Paused' THEN 'paused' WHEN 'Draining' THEN 'stopping' WHEN 'Crashed' THEN 'failed' ELSE 'stopped' END
                    );
                END;

                CREATE TRIGGER update_direct_local_control_after_sandbox_status
                AFTER UPDATE OF status ON sandbox
                BEGIN
                    UPDATE sandbox_local_control
                    SET desired_lifecycle = CASE WHEN NEW.status IN ('Starting', 'Running', 'Paused', 'Draining') THEN 'running' ELSE 'stopped' END,
                        observed_lifecycle = CASE NEW.status WHEN 'Starting' THEN 'starting' WHEN 'Running' THEN 'running' WHEN 'Paused' THEN 'paused' WHEN 'Draining' THEN 'stopping' WHEN 'Crashed' THEN 'failed' ELSE 'stopped' END,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE sandbox_id = NEW.id AND preferred_control_mode = 'direct';
                END;

                CREATE TRIGGER delete_direct_local_control_after_sandbox
                AFTER DELETE ON sandbox
                BEGIN
                    DELETE FROM sandbox_local_control
                    WHERE sandbox_name = OLD.name
                      AND preferred_control_mode = 'direct'
                      AND (sandbox_id IS NULL OR sandbox_id = OLD.id);
                END;

                CREATE TABLE supervisor_run (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER UNIQUE REFERENCES run(id) ON DELETE CASCADE,
                    sandbox_lineage_id BLOB NOT NULL,
                    control_mode TEXT NOT NULL CHECK (control_mode IN ('direct', 'supervised')),
                    runtime_boot_id BLOB NOT NULL UNIQUE,
                    launch_attempt_id BLOB UNIQUE,
                    observed_lifecycle TEXT NOT NULL,
                    active_config_generation BIGINT,
                    runtime_revision BIGINT,
                    ownership_epoch BIGINT,
                    last_control_event_revision BIGINT,
                    process_identity BLOB,
                    agent_endpoint TEXT NOT NULL,
                    launch_plan_digest BLOB,
                    jail_plan_digest BLOB,
                    runtime_bundle_digest BLOB,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    activated_at DATETIME,
                    terminal_at DATETIME,
                    terminal_disposition TEXT
                );
                CREATE INDEX idx_supervisor_run_lineage ON supervisor_run (sandbox_lineage_id, terminal_at);

                CREATE TABLE supervisor_operation (
                    operation_id BLOB PRIMARY KEY,
                    origin_supervisor_request_id BLOB NOT NULL UNIQUE,
                    origin_request_fingerprint BLOB NOT NULL,
                    sandbox_lineage_id BLOB,
                    sandbox_name TEXT NOT NULL,
                    intent_revision BIGINT,
                    kind TEXT NOT NULL,
                    canonical_intent BLOB NOT NULL,
                    target_config_generation BIGINT,
                    target_runtime_boot_id BLOB,
                    lifecycle TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    attempt_count BIGINT NOT NULL DEFAULT 0,
                    progress_revision BIGINT NOT NULL DEFAULT 0,
                    structured_progress BLOB,
                    blocker BLOB,
                    retry_policy BLOB,
                    next_retry_at DATETIME,
                    depends_on_operation_id BLOB REFERENCES supervisor_operation(operation_id),
                    shared_convergence_key BLOB,
                    replacing_operation_id BLOB REFERENCES supervisor_operation(operation_id),
                    terminal_result_or_error BLOB,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    terminal_at DATETIME
                );
                CREATE INDEX idx_supervisor_operation_lineage ON supervisor_operation (sandbox_lineage_id, lifecycle);
                CREATE INDEX idx_supervisor_operation_name ON supervisor_operation (sandbox_name, lifecycle);

                CREATE TABLE supervisor_replacement (
                    operation_id BLOB PRIMARY KEY REFERENCES supervisor_operation(operation_id) ON DELETE CASCADE,
                    replaced_lineage_id BLOB NOT NULL,
                    replaced_sandbox_id INTEGER,
                    new_isolation_profile TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'staged' CHECK (state IN ('staged', 'rolled_back', 'committed', 'failed_after_commit')),
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    resolved_at DATETIME
                );

                CREATE TABLE supervisor_input_requirement (
                    operation_id BLOB NOT NULL REFERENCES supervisor_operation(operation_id) ON DELETE CASCADE,
                    input_slot_id BIGINT NOT NULL,
                    kind TEXT NOT NULL,
                    non_secret_constraints BLOB NOT NULL,
                    materialization_state TEXT NOT NULL DEFAULT 'required' CHECK (materialization_state IN ('required', 'materialized')),
                    managed_artifact_identity BLOB,
                    materialization_digest BLOB,
                    materialized_by_effect_id BLOB,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    materialized_at DATETIME,
                    PRIMARY KEY (operation_id, input_slot_id)
                );

                CREATE TABLE supervisor_request_replay (
                    supervisor_request_id BLOB PRIMARY KEY,
                    request_fingerprint BLOB NOT NULL,
                    request_kind TEXT NOT NULL,
                    operation_id BLOB REFERENCES supervisor_operation(operation_id),
                    response_disposition TEXT NOT NULL CHECK (response_disposition IN ('accepted', 'rejected')),
                    response_body_or_error BLOB NOT NULL,
                    catalog_revision BIGINT NOT NULL,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    retain_until DATETIME
                );

                CREATE TABLE supervisor_operation_attempt (
                    operation_attempt_id BLOB PRIMARY KEY,
                    operation_id BLOB NOT NULL REFERENCES supervisor_operation(operation_id) ON DELETE CASCADE,
                    attempt_number BIGINT NOT NULL,
                    starting_phase TEXT NOT NULL,
                    lifecycle TEXT NOT NULL,
                    started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    completed_at DATETIME,
                    result_or_error BLOB,
                    UNIQUE (operation_id, attempt_number)
                );

                CREATE TABLE supervisor_effect (
                    effect_id BLOB PRIMARY KEY,
                    operation_id BLOB NOT NULL REFERENCES supervisor_operation(operation_id) ON DELETE CASCADE,
                    operation_attempt_id BLOB REFERENCES supervisor_operation_attempt(operation_attempt_id),
                    sandbox_lineage_id BLOB NOT NULL,
                    kind TEXT NOT NULL,
                    target_identity BLOB NOT NULL,
                    canonical_effect_digest BLOB NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('prepared', 'issued', 'observed', 'failed')),
                    control_request_id BLOB,
                    runtime_boot_id BLOB,
                    expected_runtime_revision BIGINT,
                    expected_ownership_epoch BIGINT,
                    expected_quiesce_generation BIGINT,
                    launch_attempt_id BLOB,
                    external_receipt_or_evidence BLOB,
                    prepared_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    issued_at DATETIME,
                    observed_at DATETIME,
                    terminal_error BLOB
                );
                CREATE INDEX idx_supervisor_effect_lineage ON supervisor_effect (sandbox_lineage_id, state);

                CREATE TABLE supervisor_catalog_event (
                    catalog_revision BIGINT PRIMARY KEY,
                    event_kind TEXT NOT NULL,
                    sandbox_lineage_id BLOB,
                    operation_id BLOB,
                    body BLOB NOT NULL,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE supervisor_cleanup_obligation (
                    cleanup_id BLOB PRIMARY KEY,
                    sandbox_lineage_id BLOB NOT NULL,
                    supervisor_run_id INTEGER UNIQUE REFERENCES supervisor_run(id) ON DELETE SET NULL,
                    target_capability_identity BLOB NOT NULL,
                    phase TEXT NOT NULL,
                    attempt_count BIGINT NOT NULL DEFAULT 0,
                    next_retry_at DATETIME,
                    terminal_result BLOB
                );

                CREATE TABLE supervisor_deletion_tombstone (
                    sandbox_lineage_id BLOB PRIMARY KEY,
                    final_operation_id BLOB NOT NULL,
                    request_replay_digest BLOB NOT NULL,
                    final_catalog_revision BIGINT NOT NULL,
                    retain_until DATETIME NOT NULL
                );",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let connection = manager.get_connection();
        let row = connection
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT EXISTS(SELECT 1 FROM sandbox_local_control WHERE preferred_control_mode = 'supervised') OR EXISTS(SELECT 1 FROM supervisor_operation) OR EXISTS(SELECT 1 FROM supervisor_cleanup_obligation) AS incompatible",
            ))
            .await?
            .ok_or_else(|| DbErr::Custom("supervisor downgrade preflight returned no row".into()))?;
        if row.try_get::<i64>("", "incompatible")? != 0 {
            return Err(DbErr::Custom(
                "supervised ownership or durable work prevents downgrade; stop and explicitly migrate or remove supervised resources first".into(),
            ));
        }
        connection
            .execute_unprepared(
                "DROP TRIGGER delete_direct_local_control_after_sandbox;
                DROP TRIGGER update_direct_local_control_after_sandbox_status;
                DROP TRIGGER insert_direct_local_control_after_sandbox;
                DROP TABLE supervisor_deletion_tombstone;
                DROP TABLE supervisor_cleanup_obligation;
                DROP TABLE supervisor_catalog_event;
                DROP TABLE supervisor_effect;
                DROP TABLE supervisor_operation_attempt;
                DROP TABLE supervisor_request_replay;
                DROP TABLE supervisor_input_requirement;
                DROP TABLE supervisor_replacement;
                DROP TABLE supervisor_operation;
                DROP TABLE supervisor_run;
                DROP TABLE sandbox_local_control;
                DROP TABLE supervisor_catalog;",
            )
            .await?;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use sea_orm_migration::sea_orm::{ConnectionTrait, Database, DbBackend, Statement};

    use super::*;
    use crate::{Migrator, MigratorTrait};

    #[tokio::test]
    async fn existing_sandboxes_migrate_to_direct_ownership() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let migration_index = Migrator::migrations()
            .iter()
            .position(|migration| migration.name() == Migration.name())
            .unwrap();
        Migrator::up(&db, Some(migration_index as u32))
            .await
            .unwrap();
        db.execute_unprepared("INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('old', '{}', 'Running', 0)")
            .await
            .unwrap();
        Migrator::up(&db, Some(1)).await.unwrap();
        let row = db
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT preferred_control_mode, desired_lifecycle, observed_lifecycle FROM sandbox_local_control",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.try_get::<String>("", "preferred_control_mode").unwrap(),
            "direct"
        );
        assert_eq!(
            row.try_get::<String>("", "desired_lifecycle").unwrap(),
            "running"
        );
        assert_eq!(
            row.try_get::<String>("", "observed_lifecycle").unwrap(),
            "running"
        );
    }

    #[tokio::test]
    async fn deleting_a_sandbox_releases_only_direct_ownership() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        db.execute_unprepared(
            "INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('direct', '{}', 'Stopped', 0);
             INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('supervised', '{}', 'Stopped', 0);
             UPDATE sandbox_local_control SET sandbox_lineage_id = X'02020202020202020202020202020202', preferred_control_mode = 'supervised' WHERE sandbox_name = 'supervised';
             DELETE FROM sandbox WHERE name IN ('direct', 'supervised');",
        )
        .await
        .unwrap();
        let rows = db
            .query_all_raw(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT sandbox_name, sandbox_id FROM sandbox_local_control ORDER BY sandbox_name",
            ))
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].try_get::<String>("", "sandbox_name").unwrap(),
            "supervised"
        );
        assert_eq!(
            rows[0].try_get::<Option<i32>>("", "sandbox_id").unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn downgrade_refuses_supervised_state_without_dropping_tables() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        db.execute_unprepared("INSERT INTO sandbox (name, config, status, ephemeral) VALUES ('new', '{}', 'Stopped', 0); UPDATE sandbox_local_control SET sandbox_lineage_id = X'01010101010101010101010101010101', preferred_control_mode = 'supervised' WHERE sandbox_name = 'new'")
            .await
            .unwrap();
        let error = Migration.down(&SchemaManager::new(&db)).await.unwrap_err();
        assert!(error.to_string().contains("supervised ownership"));
        let row = db
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT COUNT(*) AS count FROM sandbox_local_control",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<i64>("", "count").unwrap(), 1);
    }
}
