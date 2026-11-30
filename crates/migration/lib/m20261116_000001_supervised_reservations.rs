//! Preserve supervisor-owned resource claims independently of coordinator file locks.

use sea_orm_migration::prelude::*;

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
        // Deliberately no cascading foreign keys: losing lifecycle bookkeeping must never free
        // resources. The allocator inserts this owner and the ordinary capacity rows atomically.
        manager.get_connection().execute_unprepared(
            "CREATE TABLE supervisor_resource_reservation (
                resource_kind TEXT NOT NULL CHECK(resource_kind IN ('cpu', 'writeback')),
                allocation_id TEXT NOT NULL CHECK(length(allocation_id) = 32 AND allocation_id NOT GLOB '*[^0-9a-f]*'),
                run_id INTEGER NOT NULL,
                sandbox_lineage_id BLOB NOT NULL CHECK(typeof(sandbox_lineage_id) = 'blob' AND length(sandbox_lineage_id) = 16),
                runtime_boot_id BLOB NOT NULL CHECK(typeof(runtime_boot_id) = 'blob' AND length(runtime_boot_id) = 16),
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(resource_kind, allocation_id),
                UNIQUE(resource_kind, runtime_boot_id)
            );
            CREATE INDEX idx_supervisor_resource_reservation_run ON supervisor_resource_reservation(run_id);
            CREATE TRIGGER supervisor_reservation_identity_insert
            BEFORE INSERT ON supervisor_resource_reservation
            WHEN NOT EXISTS (
                SELECT 1 FROM run r JOIN sandbox_local_control c ON c.sandbox_id = r.sandbox_id
                WHERE r.id = NEW.run_id AND c.sandbox_lineage_id = NEW.sandbox_lineage_id
                  AND c.preferred_control_mode = 'supervised'
            ) OR (NEW.resource_kind = 'cpu' AND NOT EXISTS (
                SELECT 1 FROM cpu_allocation a WHERE a.id = NEW.allocation_id AND a.run_id = NEW.run_id AND a.lease_name = a.id || '.lock'
            )) OR (NEW.resource_kind = 'writeback' AND NOT EXISTS (
                SELECT 1 FROM writeback_allocation a WHERE a.id = NEW.allocation_id AND a.run_id = NEW.run_id AND a.lease_name = a.id || '.lock'
            ))
            BEGIN SELECT RAISE(ABORT, 'supervised reservation owner does not match allocation'); END;
            CREATE TRIGGER supervisor_reservation_identity_update
            BEFORE UPDATE ON supervisor_resource_reservation
            BEGIN SELECT RAISE(ABORT, 'supervised reservation identity is immutable'); END;
            CREATE TRIGGER supervisor_reservation_cpu_delete
            BEFORE DELETE ON cpu_allocation
            WHEN EXISTS (SELECT 1 FROM supervisor_resource_reservation WHERE resource_kind = 'cpu' AND allocation_id = OLD.id)
            BEGIN SELECT RAISE(ABORT, 'supervised CPU reservation requires host reconciliation'); END;
            CREATE TRIGGER supervisor_reservation_cpu_identity
            BEFORE UPDATE OF id, run_id, lease_name ON cpu_allocation
            WHEN EXISTS (SELECT 1 FROM supervisor_resource_reservation WHERE resource_kind = 'cpu' AND allocation_id = OLD.id)
            BEGIN SELECT RAISE(ABORT, 'supervised CPU reservation identity is immutable'); END;
            CREATE TRIGGER supervisor_reservation_writeback_delete
            BEFORE DELETE ON writeback_allocation
            WHEN EXISTS (SELECT 1 FROM supervisor_resource_reservation WHERE resource_kind = 'writeback' AND allocation_id = OLD.id)
            BEGIN SELECT RAISE(ABORT, 'supervised writeback reservation requires host reconciliation'); END;
            CREATE TRIGGER supervisor_reservation_writeback_identity
            BEFORE UPDATE ON writeback_allocation
            WHEN EXISTS (SELECT 1 FROM supervisor_resource_reservation WHERE resource_kind = 'writeback' AND allocation_id = OLD.id)
            BEGIN SELECT RAISE(ABORT, 'supervised writeback reservation identity is immutable'); END;
            CREATE TRIGGER supervisor_reservation_run_delete
            BEFORE DELETE ON run
            WHEN EXISTS (SELECT 1 FROM supervisor_resource_reservation WHERE run_id = OLD.id)
            BEGIN SELECT RAISE(ABORT, 'run has outstanding supervised resource reservations'); END;
            CREATE TRIGGER supervisor_reservation_cpu_capacity_delete
            BEFORE DELETE ON cpu_allocation_cpu
            WHEN EXISTS (SELECT 1 FROM supervisor_resource_reservation WHERE resource_kind = 'cpu' AND allocation_id = OLD.allocation_id)
            BEGIN SELECT RAISE(ABORT, 'supervised CPU capacity requires host reconciliation'); END;
            CREATE TRIGGER supervisor_reservation_cpu_capacity_update
            BEFORE UPDATE ON cpu_allocation_cpu
            WHEN EXISTS (SELECT 1 FROM supervisor_resource_reservation WHERE resource_kind = 'cpu' AND allocation_id IN (OLD.allocation_id, NEW.allocation_id))
            BEGIN SELECT RAISE(ABORT, 'supervised CPU capacity requires host reconciliation'); END;
            CREATE TRIGGER supervisor_reservation_memory_capacity_delete
            BEFORE DELETE ON memory_allocation_node
            WHEN EXISTS (SELECT 1 FROM supervisor_resource_reservation WHERE resource_kind = 'cpu' AND allocation_id = OLD.allocation_id)
            BEGIN SELECT RAISE(ABORT, 'supervised memory capacity requires host reconciliation'); END;
            CREATE TRIGGER supervisor_reservation_memory_capacity_update
            BEFORE UPDATE ON memory_allocation_node
            WHEN EXISTS (SELECT 1 FROM supervisor_resource_reservation WHERE resource_kind = 'cpu' AND allocation_id IN (OLD.allocation_id, NEW.allocation_id))
            BEGIN SELECT RAISE(ABORT, 'supervised memory capacity requires host reconciliation'); END;"
        ).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let connection = manager.get_connection();
        let row = connection
            .query_one_raw(sea_orm_migration::sea_orm::Statement::from_string(
                sea_orm_migration::sea_orm::DbBackend::Sqlite,
                "SELECT COUNT(*) AS count FROM supervisor_resource_reservation",
            ))
            .await?
            .ok_or_else(|| DbErr::Custom("missing reservation count".into()))?;
        if row.try_get::<i64>("", "count")? != 0 {
            return Err(DbErr::Custom("cannot downgrade with outstanding supervised resource reservations; reconcile their exact runtime owners first".into()));
        }
        connection
            .execute_unprepared(
                "DROP TRIGGER supervisor_reservation_memory_capacity_update;
             DROP TRIGGER supervisor_reservation_memory_capacity_delete;
             DROP TRIGGER supervisor_reservation_cpu_capacity_update;
             DROP TRIGGER supervisor_reservation_cpu_capacity_delete;
             DROP TRIGGER supervisor_reservation_run_delete;
             DROP TRIGGER supervisor_reservation_writeback_identity;
             DROP TRIGGER supervisor_reservation_writeback_delete;
             DROP TRIGGER supervisor_reservation_cpu_identity;
             DROP TRIGGER supervisor_reservation_cpu_delete;
             DROP TRIGGER supervisor_reservation_identity_update;
             DROP TRIGGER supervisor_reservation_identity_insert;
             DROP TABLE supervisor_resource_reservation;",
            )
            .await?;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
#[path = "supervised_reservations_tests.rs"]
mod tests;
