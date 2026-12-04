//! Keep the sandbox request separate from the limits attested by each runtime boot.

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm;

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
                "
            ALTER TABLE sandbox_local_control ADD COLUMN jail_limits_requested BLOB;
            ALTER TABLE supervisor_replacement ADD COLUMN jail_limits_requested BLOB;
            ALTER TABLE supervisor_run ADD COLUMN jail_limits_applied BLOB;
        ",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        if db.query_one_raw(sea_orm::Statement::from_string(sea_orm::DatabaseBackend::Sqlite,
            "SELECT 1 WHERE EXISTS (SELECT 1 FROM sandbox_local_control WHERE jail_limits_requested IS NOT NULL)
             OR EXISTS (SELECT 1 FROM supervisor_replacement WHERE jail_limits_requested IS NOT NULL)
             OR EXISTS (SELECT 1 FROM supervisor_run WHERE jail_limits_applied IS NOT NULL)".to_owned())).await?.is_some() {
            return Err(DbErr::Custom("cannot discard retained jail requests or applied run evidence".into()));
        }
        db.execute_unprepared(
            "
            ALTER TABLE supervisor_run DROP COLUMN jail_limits_applied;
            ALTER TABLE supervisor_replacement DROP COLUMN jail_limits_requested;
            ALTER TABLE sandbox_local_control DROP COLUMN jail_limits_requested;
        ",
        )
        .await?;
        Ok(())
    }
}
