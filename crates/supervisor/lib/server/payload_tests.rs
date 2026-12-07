//! Real authenticated transport and catalog admission checks; these do not launch a VM.

use microsandbox::context::LocalContext;
use microsandbox_protocol::supervisor::{
    ClientInstanceId, CreateSandboxIntent, CreateSnapshotArchiveIntent, CreateSnapshotIntent,
    DurableMutation, Mutation, SandboxCreateOptions, SandboxLineageId, SandboxLocator,
    SnapshotCaptureOptions, StopSupervisorIntent, SupervisorRequestId, VersionedDocument,
};
use microsandbox_supervisor_client::{
    CreateSnapshot, CreateSnapshotArchive, GetSupervisorStatus, StopSupervisor, SupervisorClient,
    SupervisorClientConfig, SupervisorClientError,
};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

use super::{Envelope, LaunchProfile, SupervisorServer, supervisor_home_digest};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn request_id(value: u8) -> SupervisorRequestId {
    SupervisorRequestId([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, value])
}

fn options() -> SnapshotCaptureOptions {
    SnapshotCaptureOptions {
        guest_flush: microsandbox_types::GuestFlush::Required,
        name: "capture".into(),
        group: None,
        dest_dir: None,
        labels: Vec::new(),
        force: false,
        record_integrity: true,
        full: false,
    }
}

fn assert_peer_code(error: SupervisorClientError, expected: &str) {
    let SupervisorClientError::Peer { error, .. } = error else {
        panic!("expected structured peer rejection, received {error:?}");
    };
    assert_eq!(error.code, expected);
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn historical_stop_replay_does_not_drain_replacement_with_new_work() {
    let directory = crate::test_home::private_home();
    let backend = std::sync::Arc::new(
        LocalContext::builder()
            .home(directory.path())
            .build()
            .unwrap(),
    );
    let first = SupervisorServer::from_backend(backend.clone(), LaunchProfile::Explicit)
        .await
        .unwrap();
    let stop = StopSupervisorIntent {
        supervisor_request_id: request_id(70),
    };
    let frame = Envelope::new(
        microsandbox_protocol::supervisor::SUPERVISOR_GENERATION,
        "supervisor.stop",
        &stop,
    )
    .unwrap()
    .frame(1, 0)
    .unwrap();
    let (_, _, original) = first.dispatch_inner(frame.clone()).await.unwrap();
    assert!(first.status().await.unwrap().draining);
    let old_instance = first.store.instance_id();
    drop(first);

    let replacement = SupervisorServer::from_backend(backend, LaunchProfile::Explicit)
        .await
        .unwrap();
    assert_ne!(replacement.store.instance_id(), old_instance);
    replacement
        .store
        .accept_create(&DurableMutation {
            mutation: Mutation {
                supervisor_request_id: request_id(71),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: SandboxLineageId([71; 16]),
                    name: "new-obligation".into(),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options: SandboxCreateOptions::default(),
                    isolation_profile: "none".into(),
                },
            },
            input_requirements: Vec::new(),
        })
        .await
        .unwrap();
    let revision = replacement.store.catalog_revision().await.unwrap();
    let (_, _, replayed) = replacement.dispatch_inner(frame).await.unwrap();
    assert_eq!(replayed, original);
    let status = replacement.status().await.unwrap();
    assert!(!status.draining);
    assert_eq!(status.obligations.non_terminal_operations, 1);
    assert_eq!(status.catalog_revision, revision);

    // History is replayable, but a genuinely new stop must evaluate today's obligations.
    let new_stop = Envelope::new(
        microsandbox_protocol::supervisor::SUPERVISOR_GENERATION,
        "supervisor.stop",
        &StopSupervisorIntent {
            supervisor_request_id: request_id(72),
        },
    )
    .unwrap()
    .frame(2, 0)
    .unwrap();
    let error = replacement
        .dispatch_inner(new_stop)
        .await
        .unwrap_err()
        .public_error();
    assert_eq!(error.code, "operation_conflict");
    assert!(!replacement.status().await.unwrap().draining);
}

#[tokio::test]
async fn typed_snapshot_paths_are_rejected_over_socket_before_catalog_admission() {
    let directory = crate::test_home::private_home();
    let backend = std::sync::Arc::new(
        LocalContext::builder()
            .home(directory.path())
            .build()
            .unwrap(),
    );
    let read = backend.db().await.unwrap().read().clone();
    let digest = supervisor_home_digest(directory.path()).unwrap();
    let server = SupervisorServer::from_backend(backend, LaunchProfile::Explicit)
        .await
        .unwrap();
    let socket = server.socket_path().to_path_buf();
    let task = tokio::spawn(server.serve());
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        if task.is_finished() {
            panic!(
                "supervisor exited before publishing its endpoint: {:?}",
                task.await
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let client = SupervisorClient::connect(
        &socket,
        SupervisorClientConfig::new(ClientInstanceId([1; 16]), digest),
    )
    .await
    .unwrap();
    let sandbox = SandboxLocator::Name {
        name: "not-created".into(),
    };
    let mut invalid = options();
    invalid.dest_dir = Some("relative-store".into());
    let error = client
        .request_typed(&CreateSnapshot(Mutation {
            supervisor_request_id: request_id(1),
            expected_catalog_revision: None,
            intent: CreateSnapshotIntent {
                sandbox: sandbox.clone(),
                options: invalid,
                capture_mode: Default::default(),
            },
        }))
        .await
        .unwrap_err();
    assert_peer_code(error, "invalid_payload");
    let error = client
        .request_typed(&CreateSnapshotArchive(Mutation {
            supervisor_request_id: request_id(2),
            expected_catalog_revision: None,
            intent: CreateSnapshotArchiveIntent {
                sandbox: sandbox.clone(),
                options: options(),
                output_path: "relative.tar".into(),
                plain_tar: true,
            },
        }))
        .await
        .unwrap_err();
    assert_peer_code(error, "invalid_payload");

    // A well-formed typed request reaches target resolution. Invalid ones above must not get
    // this far, irrespective of whether the named sandbox exists.
    let error = client
        .request_typed(&CreateSnapshot(Mutation {
            supervisor_request_id: request_id(3),
            expected_catalog_revision: None,
            intent: CreateSnapshotIntent {
                sandbox,
                options: options(),
                capture_mode: Default::default(),
            },
        }))
        .await
        .unwrap_err();
    assert_peer_code(error, "sandbox_not_found");
    for table in [
        "supervisor_operation",
        "supervisor_effect",
        "sandbox_local_control",
    ] {
        let row = read
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!("SELECT COUNT(*) AS count FROM {table}"),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            row.try_get::<i64>("", "count").unwrap(),
            0,
            "unexpected admission in {table}"
        );
    }
    assert_eq!(
        client
            .request_typed(&GetSupervisorStatus)
            .await
            .unwrap()
            .obligations
            .non_terminal_operations,
        0
    );
    assert!(
        client
            .request_typed(&StopSupervisor(StopSupervisorIntent {
                supervisor_request_id: request_id(4),
            }))
            .await
            .unwrap()
            .accepted
    );
    client.close().await;
    tokio::time::timeout(std::time::Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
