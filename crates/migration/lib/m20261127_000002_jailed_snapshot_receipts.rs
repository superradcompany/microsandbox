//! Supervisor-only snapshot evidence. The runtime never receives a catalog handle.

use sea_orm_migration::{prelude::*, sea_orm};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const UP_SQL: &str = "\
ALTER TABLE supervisor_run ADD COLUMN jail_binding_names TEXT;\n\
ALTER TABLE supervisor_run ADD COLUMN jail_binding_generation INTEGER NOT NULL DEFAULT 0;\n\
CREATE TABLE supervisor_jailed_snapshot_receipt (\n\
    operation_id BLOB PRIMARY KEY NOT NULL CHECK(length(operation_id)=16),\n\
    descriptor_digest TEXT NOT NULL,\n\
    sandbox_lineage_id BLOB NOT NULL CHECK(length(sandbox_lineage_id)=16),\n\
    run_id INTEGER NOT NULL,\n\
    runtime_boot_id BLOB NOT NULL CHECK(length(runtime_boot_id)=16),\n\
    binding_generation INTEGER NOT NULL CHECK(binding_generation>0),\n\
    binding_names TEXT NOT NULL CHECK(json_valid(binding_names) AND json_type(binding_names)='array')\n\
);\n\
CREATE INDEX idx_jailed_snapshot_descriptor ON supervisor_jailed_snapshot_receipt(descriptor_digest);\n";

const DOWN_SQL: &str = "\
DROP TABLE supervisor_jailed_snapshot_receipt;\n\
ALTER TABLE supervisor_run DROP COLUMN jail_binding_names;\n\
ALTER TABLE supervisor_run DROP COLUMN jail_binding_generation;\n";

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
        manager.get_connection().execute_unprepared(UP_SQL).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        if db
            .query_one_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Sqlite,
                "SELECT 1 WHERE EXISTS(SELECT 1 FROM supervisor_jailed_snapshot_receipt) \
                 OR EXISTS(SELECT 1 FROM supervisor_run WHERE jail_binding_generation != 0)"
                    .to_owned(),
            ))
            .await?
            .is_some()
        {
            return Err(DbErr::Custom(
                "cannot discard jailed configuration evidence".into(),
            ));
        }
        db.execute_unprepared(DOWN_SQL).await?;
        Ok(())
    }
}
