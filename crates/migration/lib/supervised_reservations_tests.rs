//! Exercise the real migration and ordinary allocator tables, not a replacement test schema.

use microsandbox_db::reservation::{self, ReservationOwner, ResourceKind};
use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::{
    Database, DatabaseConnection, DbBackend, Statement, TransactionTrait,
};

use super::Migration;
use crate::{Migrator, MigratorTrait};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const ID: &str = "11111111111111111111111111111111";
const OWNER: ReservationOwner = ReservationOwner {
    run_id: 1,
    sandbox_lineage_id: [1; 16],
    runtime_boot_id: [2; 16],
};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn database() -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    db.execute_unprepared(
        "PRAGMA foreign_keys=ON;
         INSERT INTO sandbox(id, name, config, status) VALUES (1, 'supervised', '{}', 'Running'), (2, 'direct', '{}', 'Running');
         UPDATE sandbox_local_control SET preferred_control_mode='supervised', sandbox_lineage_id=X'01010101010101010101010101010101' WHERE sandbox_id=1;
         INSERT INTO run(id, sandbox_id, pid, status) VALUES(1, 1, 123, 'Running'), (2, 2, 456, 'Running');
         INSERT INTO cpu_allocation(id, run_id, requested_policy, resolved_policy, enforcement, topology_fingerprint, lease_name, state, created_at)
         VALUES ('11111111111111111111111111111111', 1, 'auto', 'compact', 'pending', 'fixture', '11111111111111111111111111111111.lock', 'pending', CURRENT_TIMESTAMP),
                ('22222222222222222222222222222222', 2, 'auto', 'compact', 'pending', 'fixture', '22222222222222222222222222222222.lock', 'pending', CURRENT_TIMESTAMP);
         INSERT INTO cpu_allocation_cpu(allocation_id, vcpu_index, logical_cpu, role) VALUES ('11111111111111111111111111111111', 0, 4, 'assigned'), ('22222222222222222222222222222222', 0, 5, 'assigned');
         INSERT INTO memory_allocation_node(allocation_id, guest_numa_node, host_numa_node, boot_mib, max_mib) VALUES ('11111111111111111111111111111111', 0, 0, 512, 1024);
         INSERT INTO writeback_allocation(id, run_id, lease_name, per_disk_limit_bytes, disk_count, reserved_bytes, pool_bytes, boot_id, backing_devices, created_at)
         VALUES ('11111111111111111111111111111111', 1, '11111111111111111111111111111111.lock', 1024, 1, 1024, 4096, 'host-boot', '8:1', CURRENT_TIMESTAMP),
                ('22222222222222222222222222222222', 2, '22222222222222222222222222222222.lock', 1024, 1, 1024, 4096, 'host-boot', '8:1', CURRENT_TIMESTAMP);"
    ).await.unwrap();
    db
}

async fn claim(db: &DatabaseConnection) {
    let transaction = db.begin().await.unwrap();
    reservation::claim(&transaction, ResourceKind::Cpu, ID, OWNER)
        .await
        .unwrap();
    reservation::claim(&transaction, ResourceKind::Writeback, ID, OWNER)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
}

async fn count(db: &DatabaseConnection, table: &str) -> i64 {
    // Only constant table names from the tests reach this helper.
    db.query_one_raw(Statement::from_string(
        DbBackend::Sqlite,
        format!("SELECT COUNT(*) AS n FROM {table}"),
    ))
    .await
    .unwrap()
    .unwrap()
    .try_get("", "n")
    .unwrap()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn direct_cleanup_is_unchanged_but_supervised_capacity_cannot_be_reaped() {
    let db = database().await;
    claim(&db).await;
    for sql in [
        "DELETE FROM cpu_allocation WHERE run_id=1",
        "DELETE FROM writeback_allocation WHERE run_id=1",
        "DELETE FROM cpu_allocation_cpu WHERE logical_cpu=4",
        "DELETE FROM memory_allocation_node",
        "UPDATE cpu_allocation_cpu SET logical_cpu=99 WHERE logical_cpu=4",
        "UPDATE memory_allocation_node SET max_mib=0",
        "UPDATE cpu_allocation SET lease_name='other.lock' WHERE run_id=1",
        "UPDATE writeback_allocation SET pool_bytes=1 WHERE run_id=1",
        "DELETE FROM run WHERE id=1",
        "DELETE FROM sandbox WHERE id=1",
        "UPDATE supervisor_resource_reservation SET runtime_boot_id=randomblob(16)",
    ] {
        assert!(
            db.execute_unprepared(sql).await.is_err(),
            "must refuse: {sql}"
        );
        assert_eq!(count(&db, "supervisor_resource_reservation").await, 2);
    }
    // Existing direct runtime SQL still updates/releases its own records and cascades normally.
    db.execute_unprepared("UPDATE cpu_allocation_cpu SET role='assigned' WHERE logical_cpu=5; DELETE FROM writeback_allocation WHERE run_id=2; DELETE FROM run WHERE id=2").await.unwrap();
    assert_eq!(count(&db, "cpu_allocation").await, 1);
    assert_eq!(count(&db, "writeback_allocation").await, 1);
    assert_eq!(count(&db, "cpu_allocation_cpu").await, 1);
}

#[tokio::test]
async fn terminal_catalog_status_is_not_release_authority() {
    let db = database().await;
    claim(&db).await;
    db.execute_unprepared("UPDATE run SET status='Terminated' WHERE id=1; UPDATE sandbox SET status='Stopped' WHERE id=1").await.unwrap();
    assert!(
        db.execute_unprepared("DELETE FROM run WHERE id=1")
            .await
            .is_err()
    );
    assert_eq!(count(&db, "supervisor_resource_reservation").await, 2);
}

#[tokio::test]
async fn owner_and_capacity_publication_roll_back_together() {
    let db = database().await;
    let transaction = db.begin().await.unwrap();
    reservation::claim(&transaction, ResourceKind::Cpu, ID, OWNER)
        .await
        .unwrap();
    transaction.rollback().await.unwrap();
    assert_eq!(count(&db, "supervisor_resource_reservation").await, 0);
    claim(&db).await;
    let transaction = db.begin().await.unwrap();
    assert!(
        reservation::claim(&transaction, ResourceKind::Cpu, ID, OWNER)
            .await
            .is_err()
    );
    transaction.rollback().await.unwrap();
    assert_eq!(count(&db, "supervisor_resource_reservation").await, 2);
}

#[tokio::test]
async fn admission_rejects_wrong_lineage_direct_owner_and_missing_allocation() {
    let db = database().await;
    for owner in [
        ReservationOwner {
            sandbox_lineage_id: [9; 16],
            ..OWNER
        },
        ReservationOwner { run_id: 2, ..OWNER },
        ReservationOwner {
            runtime_boot_id: [0; 16],
            ..OWNER
        },
    ] {
        let transaction = db.begin().await.unwrap();
        assert!(
            reservation::claim(&transaction, ResourceKind::Cpu, ID, owner)
                .await
                .is_err()
        );
        transaction.rollback().await.unwrap();
    }
    let transaction = db.begin().await.unwrap();
    assert!(
        reservation::claim(
            &transaction,
            ResourceKind::Cpu,
            "33333333333333333333333333333333",
            OWNER
        )
        .await
        .is_err()
    );
    transaction.rollback().await.unwrap();
    assert_eq!(count(&db, "supervisor_resource_reservation").await, 0);
}

#[tokio::test]
async fn retirement_requires_exact_owner_and_commits_capacity_with_ownership() {
    let db = database().await;
    claim(&db).await;
    for owner in [
        ReservationOwner {
            runtime_boot_id: [9; 16],
            ..OWNER
        },
        ReservationOwner {
            sandbox_lineage_id: [9; 16],
            ..OWNER
        },
        ReservationOwner { run_id: 2, ..OWNER },
    ] {
        let transaction = db.begin().await.unwrap();
        assert!(
            reservation::retire_reconciled(&transaction, ResourceKind::Cpu, ID, owner)
                .await
                .is_err()
        );
        // Catching an error and committing the outer transaction must not erase any ownership.
        transaction.commit().await.unwrap();
        assert_eq!(count(&db, "supervisor_resource_reservation").await, 2);
    }
    let transaction = db.begin().await.unwrap();
    reservation::retire_reconciled(&transaction, ResourceKind::Cpu, ID, OWNER)
        .await
        .unwrap();
    transaction.rollback().await.unwrap();
    assert_eq!(count(&db, "supervisor_resource_reservation").await, 2);
    for kind in [ResourceKind::Cpu, ResourceKind::Writeback] {
        let transaction = db.begin().await.unwrap();
        reservation::retire_reconciled(&transaction, kind, ID, OWNER)
            .await
            .unwrap();
        transaction.commit().await.unwrap();
    }
    assert_eq!(count(&db, "supervisor_resource_reservation").await, 0);
    assert_eq!(count(&db, "cpu_allocation").await, 1);
    assert_eq!(count(&db, "writeback_allocation").await, 1);
    db.execute_unprepared("DELETE FROM run WHERE id=1")
        .await
        .unwrap();
}

#[tokio::test]
async fn downgrade_refuses_live_obligations_and_preserves_the_guards() {
    let db = database().await;
    claim(&db).await;
    let error = Migration.down(&SchemaManager::new(&db)).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("outstanding supervised resource reservations")
    );
    assert!(
        db.execute_unprepared("DELETE FROM run WHERE id=1")
            .await
            .is_err()
    );
    assert_eq!(count(&db, "supervisor_resource_reservation").await, 2);
}

#[tokio::test]
async fn empty_reservation_schema_can_downgrade_without_touching_direct_allocations() {
    let db = database().await;
    Migration.down(&SchemaManager::new(&db)).await.unwrap();
    assert_eq!(count(&db, "cpu_allocation").await, 2);
    assert_eq!(count(&db, "writeback_allocation").await, 2);
}

#[tokio::test]
async fn failed_capacity_retirement_restores_ownership_even_if_caller_commits() {
    let db = database().await;
    claim(&db).await;
    db.execute_unprepared("CREATE TRIGGER injected_retirement_failure BEFORE DELETE ON cpu_allocation BEGIN SELECT RAISE(ABORT, 'injected capacity failure'); END;").await.unwrap();
    let transaction = db.begin().await.unwrap();
    assert!(
        reservation::retire_reconciled(&transaction, ResourceKind::Cpu, ID, OWNER)
            .await
            .is_err()
    );
    transaction.commit().await.unwrap();
    assert_eq!(count(&db, "supervisor_resource_reservation").await, 2);
    assert_eq!(count(&db, "cpu_allocation").await, 2);
    assert!(
        db.execute_unprepared("DELETE FROM run WHERE id=1")
            .await
            .is_err()
    );
}
