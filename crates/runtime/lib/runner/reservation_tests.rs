//! Real-process loss of the reservation owner, followed by an independent allocator connection.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use microsandbox_db::DbWriteConnection;
use microsandbox_db::entity::{cpu_allocation, writeback_allocation};
use microsandbox_db::reservation::ReservationOwner;
use microsandbox_migration::{Migrator, MigratorTrait};
use microsandbox_types::CpuPlacement;
use sea_orm::{ConnectionTrait, EntityTrait};

use crate::{cpu, writeback};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CHILD_DIRECTORY: &str = "MSB_RESERVATION_TEST_DIRECTORY";
const OWNER: ReservationOwner = ReservationOwner {
    run_id: 1,
    sandbox_lineage_id: [1; 16],
    runtime_boot_id: [2; 16],
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct ChildGuard(Child);

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for ChildGuard {
    fn drop(&mut self) {
        // This child is created solely by this test. Never leave its deliberately parked process
        // running if a prerequisite assertion fails, and never signal a separately looked-up PID.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn open(directory: &Path) -> DbWriteConnection {
    DbWriteConnection::open(
        &directory.join("catalog.db"),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
    .unwrap()
}

fn request() -> cpu::PlacementRequest {
    cpu::PlacementRequest {
        policy: CpuPlacement::Auto,
        max_vcpus: 1,
        boot_memory_mib: 512,
        max_memory_mib: 512,
        profile: None,
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "subprocess fixture; invoked and killed by reservations_survive_owner_process_death"]
async fn reservation_owner_process() {
    let directory =
        std::env::var_os(CHILD_DIRECTORY).expect("parent must supply isolated directory");
    let directory = Path::new(&directory);
    let db = open(directory).await;
    let _cpu = cpu::reserve_supervised(&db, OWNER, &directory.join("cpu-leases"), request())
        .await
        .unwrap();
    let _writeback = writeback::reserve_supervised_writeback(
        &db,
        OWNER,
        &directory.join("writeback-leases"),
        Some(4096),
        Some(4096),
        &[directory.join("disk.raw")],
    )
    .await
    .unwrap();
    // Publication follows both committed allocations. Parent kills us without Rust destructors.
    std::fs::write(directory.join("ready"), b"ready").unwrap();
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

#[tokio::test]
async fn reservations_survive_owner_process_death() {
    let directory = tempfile::tempdir().unwrap();
    let db = open(directory.path()).await;
    Migrator::up(db.inner(), None).await.unwrap();
    db.execute_unprepared(
        "INSERT INTO sandbox(id, name, config, status) VALUES (1, 'owned', '{}', 'Running'), (2, 'direct', '{}', 'Running');
         UPDATE sandbox_local_control SET preferred_control_mode='supervised', sandbox_lineage_id=X'01010101010101010101010101010101' WHERE sandbox_id=1;
         INSERT INTO run(id, sandbox_id, pid, status) VALUES (1, 1, 123, 'Running'), (2, 2, 456, 'Running');"
    ).await.unwrap();
    std::fs::File::create(directory.path().join("disk.raw")).unwrap();
    // Invalid ownership must roll back ordinary capacity rows even after preparation ran.
    let wrong_owner = ReservationOwner {
        sandbox_lineage_id: [9; 16],
        ..OWNER
    };
    assert!(
        cpu::reserve_supervised(
            &db,
            wrong_owner,
            &directory.path().join("cpu-leases"),
            request()
        )
        .await
        .is_err()
    );
    assert!(
        writeback::reserve_supervised_writeback(
            &db,
            wrong_owner,
            &directory.path().join("writeback-leases"),
            Some(4096),
            Some(4096),
            &[directory.path().join("disk.raw")]
        )
        .await
        .is_err()
    );
    assert!(
        cpu_allocation::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        writeback_allocation::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .is_empty()
    );
    let mut child = ChildGuard(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "runner::reservation_tests::reservation_owner_process",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD_DIRECTORY, directory.path())
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(20), async {
        while !directory.path().join("ready").exists() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "reservation owner exited before ready"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("reservation owner did not become ready");
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    drop(db);

    // A replacement process/connection has no file-lock handle from the first owner.
    let replacement = open(directory.path()).await;
    let cpu_rows = cpu_allocation::Entity::find()
        .all(&replacement)
        .await
        .unwrap();
    let writeback_rows = writeback_allocation::Entity::find()
        .all(&replacement)
        .await
        .unwrap();
    assert_eq!(cpu_rows.len(), 1);
    assert_eq!(writeback_rows.len(), 1);
    assert!(
        !directory
            .path()
            .join("cpu-leases")
            .join(&cpu_rows[0].lease_name)
            .exists()
    );
    assert!(
        !directory
            .path()
            .join("writeback-leases")
            .join(&writeback_rows[0].lease_name)
            .exists()
    );

    let direct_cpu = cpu::acquire(
        &replacement,
        2,
        &directory.path().join("cpu-leases"),
        request(),
    )
    .await
    .unwrap();
    let direct_writeback = writeback::acquire(
        &replacement,
        2,
        &directory.path().join("writeback-leases"),
        Some(4096),
        Some(4096),
        &[directory.path().join("disk.raw")],
    )
    .await
    .unwrap();
    assert_eq!(
        cpu_allocation::Entity::find()
            .all(&replacement)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        writeback_allocation::Entity::find()
            .all(&replacement)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(direct_writeback.limit().unwrap().target_bytes(), 2048);

    // Normal direct release still works, but cannot release the supervisor's surviving claims.
    direct_writeback.release(&replacement).await.unwrap();
    direct_cpu.release(&replacement).await.unwrap();
    assert_eq!(
        cpu_allocation::Entity::find()
            .all(&replacement)
            .await
            .unwrap(),
        cpu_rows
    );
    assert_eq!(
        writeback_allocation::Entity::find()
            .all(&replacement)
            .await
            .unwrap(),
        writeback_rows
    );
    assert!(
        cpu::reserve_supervised(
            &replacement,
            OWNER,
            &directory.path().join("cpu-leases"),
            request()
        )
        .await
        .is_err()
    );
}
