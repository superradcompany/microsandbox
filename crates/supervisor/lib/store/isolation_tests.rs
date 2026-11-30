//! Admission must not reserve names, rewrite policy, or enqueue work on unsupported confinement.

use std::time::Duration;

use microsandbox_migration::{Migrator, MigratorTrait};
use microsandbox_protocol::supervisor::ForkChild;

use super::*;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn store() -> (tempfile::TempDir, SupervisorStore) {
    let directory = crate::test_home::private_home();
    let pools = DbPools::open(
        &directory.path().join("msb.db"),
        2,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    Migrator::up(pools.write().inner(), None).await.unwrap();
    (directory, SupervisorStore::from_pools(&pools))
}

fn mutation<T>(intent: T) -> Mutation<T> {
    Mutation {
        supervisor_request_id: crate::new_supervisor_request_id(),
        expected_catalog_revision: None,
        intent,
    }
}

fn document() -> VersionedDocument {
    VersionedDocument {
        schema_generation: 1,
        cbor: vec![0xa0],
    }
}

fn rejected<T: std::fmt::Debug>(result: SupervisorServiceResult<T>) {
    let error = result.unwrap_err().public_error();
    assert_eq!(error.code, "unsupported_isolation_profile");
    assert_eq!(
        error.retry_class,
        microsandbox_protocol::supervisor::RetryClass::Never
    );
}

async fn assert_no_admission(store: &SupervisorStore, revision: u64, records: u64) {
    assert_eq!(store.catalog_revision().await.unwrap(), revision);
    for table in [
        "supervisor_operation",
        "supervisor_effect",
        "supervisor_request_replay",
        "supervisor_replacement",
    ] {
        assert_eq!(
            scalar_u64(
                &store.read,
                &format!("SELECT COUNT(*) AS value FROM {table}")
            )
            .await
            .unwrap(),
            0,
            "{table}"
        );
    }
    assert_eq!(
        scalar_u64(
            &store.read,
            "SELECT COUNT(*) AS value FROM sandbox_local_control"
        )
        .await
        .unwrap(),
        records
    );
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn unsupported_explicit_profiles_are_rejected_before_admission() {
    let (_directory, store) = store().await;
    let revision = store.catalog_revision().await.unwrap();
    for profile in ["linux-jail-v1", "linux-v1", "unknown", "", "NONE", "none "] {
        let create = DurableMutation {
            mutation: mutation(CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([1; 16]),
                name: "rejected".into(),
                spec: document(),
                create_options: Default::default(),
                isolation_profile: profile.into(),
            }),
            input_requirements: vec![],
        };
        rejected(store.accept_create(&create).await);
        let restore = DurableMutation {
            mutation: mutation(RestoreSnapshotIntent {
                sandbox_lineage_id: SandboxLineageId([2; 16]),
                name: "rejected".into(),
                options: document(),
                create_options: Default::default(),
                isolation_profile: profile.into(),
            }),
            input_requirements: vec![],
        };
        rejected(store.accept_restore(&restore).await);
        let start = mutation(StartSandboxIntent {
            sandbox: SandboxLocator::Name {
                name: "does-not-exist".into(),
            },
            control_mode: None,
            isolation_profile: Some(profile.into()),
        });
        rejected(
            store
                .accept_start(&start, &wire::encode(&start).unwrap())
                .await,
        );
        assert_no_admission(&store, revision, 0).await;
    }
}

#[tokio::test]
async fn inherited_unsupported_policy_cannot_start_restart_fork_or_handoff() {
    let (_directory, store) = store().await;
    // Represent a row accepted by the old development supervisor. No migration rewrites it.
    store.write.execute_unprepared(
        "INSERT INTO sandbox_local_control (sandbox_lineage_id, sandbox_name, preferred_control_mode, desired_lifecycle, observed_lifecycle, isolation_profile) VALUES (X'01010101010101010101010101010101', 'legacy-policy', 'supervised', 'stopped', 'stopped', 'linux-jail-v1')"
    ).await.unwrap();
    let revision = store.catalog_revision().await.unwrap();
    let locator = SandboxLocator::Name {
        name: "legacy-policy".into(),
    };
    for control_mode in [
        None,
        Some(LocalControlMode::Supervised),
        Some(LocalControlMode::Direct),
    ] {
        let start = mutation(StartSandboxIntent {
            sandbox: locator.clone(),
            control_mode,
            isolation_profile: None,
        });
        rejected(
            store
                .accept_start(&start, &wire::encode(&start).unwrap())
                .await,
        );
    }
    for kind in ["sandbox.start", "sandbox.restart"] {
        let action = mutation(SandboxActionIntent {
            sandbox: locator.clone(),
        });
        rejected(
            store
                .accept_action(kind, &action, &wire::encode(&action).unwrap())
                .await,
        );
    }
    let fork = mutation(ForkSandboxIntent {
        sandbox: locator.clone(),
        children: vec![ForkChild {
            sandbox_lineage_id: SandboxLineageId([2; 16]),
            name: "child".into(),
            patch: None,
        }],
        options: microsandbox_protocol::supervisor::ForkSandboxOptions {
            guest_flush: microsandbox_types::GuestFlush::Required,
            record_integrity: false,
        },
    });
    rejected(
        store
            .accept_fork(&fork, &wire::encode(&fork).unwrap())
            .await,
    );
    assert_no_admission(&store, revision, 1).await;
    let record = store.inspect(&locator).await.unwrap();
    assert_eq!(record.isolation_profile, "linux-jail-v1");
    assert_eq!(record.observed_state, ObservedSandboxState::Stopped);

    // Termination/removal remain available: refusing a launch must not strand cleanup.
    let remove = mutation(SandboxActionIntent { sandbox: locator });
    store
        .accept_action("sandbox.remove", &remove, &wire::encode(&remove).unwrap())
        .await
        .unwrap();
}
