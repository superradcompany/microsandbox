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
async fn inline_rotation_only_lives_in_the_borrowed_slot() {
    use microsandbox_protocol::supervisor::{
        InputDeliveryId, InputSlotId, ModifySandboxIntent, TransientInput, TransientInputDelivery,
    };
    const SENTINEL: &str = "test-only-rotate-value-canary";
    let (dir, store) = store().await;
    store.write.execute_unprepared("INSERT INTO sandbox_local_control (sandbox_lineage_id,sandbox_name,preferred_control_mode,desired_lifecycle,observed_lifecycle) VALUES (X'03030303030303030303030303030303','rotation','supervised','running','running')").await.unwrap();
    let mut patch = microsandbox_types::SandboxModificationPatch::default();
    patch.labels.push(("owner".into(), "ci".into()));
    patch
        .secrets
        .push(microsandbox_types::SecretModificationPatch {
            name: "TOKEN".into(),
            ..Default::default()
        });
    let slot_id = InputSlotId(1);
    let mut durable = DurableMutation {
        mutation: mutation(ModifySandboxIntent {
            sandbox: SandboxLocator::Name {
                name: "rotation".into(),
            },
            track_resize: false,
            apply_policy: microsandbox_types::ModificationPolicy::NoRestart,
            patch: VersionedDocument {
                schema_generation: 1,
                cbor: wire::encode(&patch).unwrap(),
            },
        }),
        input_requirements: vec![InputRequirement::InlineSecret { slot_id }],
    };
    let op = store.accept_modify(&durable).await.unwrap().operation;
    assert_eq!(op.lifecycle, OperationLifecycle::Blocked);
    let leases = crate::TransientInputLeases::default();
    assert!(
        leases
            .borrow(op.operation_id, &durable.input_requirements)
            .await
            .is_none()
    );
    leases
        .attach(
            op.operation_id,
            &durable.input_requirements,
            TransientInputDelivery {
                input_delivery_id: InputDeliveryId([5; 16]),
                inputs: vec![TransientInput::InlineSecret {
                    slot_id,
                    value: SENTINEL.to_owned().into(),
                }],
            },
        )
        .await
        .unwrap();
    let borrowed = leases
        .borrow(op.operation_id, &durable.input_requirements)
        .await
        .unwrap();
    assert_eq!(borrowed.inline_secret(slot_id).unwrap().as_str(), SENTINEL);
    assert!(
        leases
            .borrow(op.operation_id, &durable.input_requirements)
            .await
            .is_none()
    );
    drop(borrowed);
    drop(leases);
    drop(store);
    let pools = DbPools::open(
        &dir.path().join("msb.db"),
        2,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let store = SupervisorStore::from_pools(&pools);
    let replay = store.accept_modify(&durable).await.unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation.operation_id, op.operation_id);
    // Reopening the actual catalog restores the operation, not the one-shot secret.
    let replacement = crate::TransientInputLeases::default();
    assert!(
        replacement
            .borrow(op.operation_id, &durable.input_requirements)
            .await
            .is_none()
    );
    replacement
        .attach(
            op.operation_id,
            &durable.input_requirements,
            TransientInputDelivery {
                input_delivery_id: InputDeliveryId([5; 16]),
                inputs: vec![TransientInput::InlineSecret {
                    slot_id,
                    value: SENTINEL.to_owned().into(),
                }],
            },
        )
        .await
        .unwrap();
    assert_eq!(
        replacement
            .borrow(op.operation_id, &durable.input_requirements)
            .await
            .unwrap()
            .inline_secret(slot_id)
            .unwrap()
            .as_str(),
        SENTINEL
    );

    // Reject a caller that tries to bypass the transient slot using an inline durable value.
    patch.secrets[0].value = SENTINEL.to_owned().into();
    durable.mutation.intent.patch.cbor = wire::encode(&patch).unwrap();
    durable.mutation.supervisor_request_id = crate::new_supervisor_request_id();
    assert!(matches!(
        store.accept_modify(&durable).await,
        Err(SupervisorServiceError::InvalidRequest(_))
    ));
    let rows = store.read.query_all_raw(statement("SELECT canonical_intent AS bytes FROM supervisor_operation UNION ALL SELECT response_body_or_error FROM supervisor_request_replay UNION ALL SELECT body FROM supervisor_catalog_event UNION ALL SELECT non_secret_constraints FROM supervisor_input_requirement", vec![])).await.unwrap();
    for row in rows {
        let bytes: Vec<u8> = row.try_get("", "bytes").unwrap();
        assert!(
            !bytes
                .windows(SENTINEL.len())
                .any(|part| part == SENTINEL.as_bytes())
        );
    }
}

#[tokio::test]
async fn env_secret_transient_inputs_work_on_create_and_modify_without_persisting_values() {
    use microsandbox_protocol::supervisor::{
        CreateSandboxIntent, DurableMutation, InputDeliveryId, InputRequirement, InputSlotId,
        ModifySandboxIntent, OperationLifecycle, SandboxCreateOptions, SandboxLineageId,
        SandboxLocator, TransientInput, TransientInputDelivery, VersionedDocument,
    };
    use microsandbox_types::{SecretEntry, SecretSource, SecretsConfig};

    const SENTINEL: &str = "caller-env-secret-never-in-sqlite";
    let (_dir, store) = store().await;

    let mut config = microsandbox::SandboxConfig::default();
    config.spec.name = "env-secret-box".into();
    config.spec.network.secrets = Some(SecretsConfig {
        secrets: vec![SecretEntry {
            env_var: "API_KEY".into(),
            value: zeroize::Zeroizing::new(String::new()),
            source: Some(SecretSource::Env {
                var: "API_KEY".into(),
            }),
            placeholder: "$MSB_API_KEY".into(),
            allowed_hosts: Vec::new(),
            substitution: Default::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: true,
        }],
        ..Default::default()
    });
    let spec = microsandbox::supervisor_construction_document(&config, None, false).unwrap();
    let slot_id = microsandbox::env_secret_slot_id(0).unwrap();
    assert_eq!(slot_id, InputSlotId(2));

    let valid_create = DurableMutation {
        mutation: mutation(CreateSandboxIntent {
            sandbox_lineage_id: SandboxLineageId([0x41; 16]),
            name: "env-secret-box".into(),
            spec: spec.clone(),
            create_options: SandboxCreateOptions::default(),
            isolation_profile: "none".into(),
        }),
        input_requirements: vec![InputRequirement::InlineSecret { slot_id }],
    };
    let accepted = store.accept_create(&valid_create).await.unwrap().operation;
    assert_eq!(accepted.lifecycle, OperationLifecycle::Blocked);

    // Out-of-range env secret slot must be rejected before admission.
    let invalid_slot = DurableMutation {
        mutation: mutation(CreateSandboxIntent {
            sandbox_lineage_id: SandboxLineageId([0x42; 16]),
            name: "env-secret-invalid".into(),
            spec,
            create_options: SandboxCreateOptions::default(),
            isolation_profile: "none".into(),
        }),
        input_requirements: vec![InputRequirement::InlineSecret {
            slot_id: InputSlotId(3),
        }],
    };
    assert!(matches!(
        store.accept_create(&invalid_slot).await,
        Err(SupervisorServiceError::InvalidRequest(_))
    ));

    // Env-backed secret modification accepts an InlineSecret lease while keeping source intact.
    let mut patch = microsandbox_types::SandboxModificationPatch::default();
    patch
        .secrets
        .push(microsandbox_types::SecretModificationPatch {
            name: "API_KEY".into(),
            source: Some(SecretSource::Env {
                var: "API_KEY".into(),
            }),
            ..Default::default()
        });
    let modify = DurableMutation {
        mutation: mutation(ModifySandboxIntent {
            sandbox: SandboxLocator::Name {
                name: "env-secret-box".into(),
            },
            track_resize: false,
            apply_policy: microsandbox_types::ModificationPolicy::NoRestart,
            patch: VersionedDocument {
                schema_generation: 1,
                cbor: wire::encode(&patch).unwrap(),
            },
        }),
        input_requirements: vec![InputRequirement::InlineSecret {
            slot_id: InputSlotId(1),
        }],
    };
    let mod_op = store.accept_modify(&modify).await.unwrap().operation;
    assert_eq!(mod_op.lifecycle, OperationLifecycle::Blocked);

    let leases = crate::TransientInputLeases::default();
    leases
        .attach(
            accepted.operation_id,
            &valid_create.input_requirements,
            TransientInputDelivery {
                input_delivery_id: InputDeliveryId([7; 16]),
                inputs: vec![TransientInput::InlineSecret {
                    slot_id,
                    value: SENTINEL.to_owned().into(),
                }],
            },
        )
        .await
        .unwrap();
    let borrowed = leases
        .borrow(accepted.operation_id, &valid_create.input_requirements)
        .await
        .unwrap();
    assert_eq!(borrowed.inline_secret(slot_id).unwrap().as_str(), SENTINEL);

    let rows = store.read.query_all_raw(statement("SELECT canonical_intent AS bytes FROM supervisor_operation UNION ALL SELECT response_body_or_error FROM supervisor_request_replay UNION ALL SELECT body FROM supervisor_catalog_event UNION ALL SELECT non_secret_constraints FROM supervisor_input_requirement", vec![])).await.unwrap();
    for row in rows {
        let bytes: Vec<u8> = row.try_get("", "bytes").unwrap();
        assert!(
            !bytes
                .windows(SENTINEL.len())
                .any(|part| part == SENTINEL.as_bytes())
        );
    }
}

#[tokio::test]
async fn inspect_does_not_copy_an_old_receipt_onto_a_new_boot() {
    use microsandbox_protocol::supervisor::JailLimitRequest;
    let (_dir, store) = store().await;
    let locator = SandboxLocator::Name {
        name: "receipts".into(),
    };
    let requested = JailLimitRequest {
        cpu_quota_millicores: Some(500),
        ..Default::default()
    };
    let applied = JailLimitRequest {
        max_tasks: Some(256),
        ..requested
    };
    store.write.execute_unprepared(
        "INSERT INTO sandbox (name, config, active_config, status, ephemeral) VALUES ('receipts','{}','{}','Running',0);
         UPDATE sandbox_local_control SET preferred_control_mode='supervised', isolation_profile='linux-jail-v1' WHERE sandbox_name='receipts';
         INSERT INTO run (sandbox_id,pid,status) SELECT id,501,'Running' FROM sandbox WHERE name='receipts';
         INSERT INTO supervisor_run (run_id,sandbox_lineage_id,control_mode,runtime_boot_id,observed_lifecycle,agent_endpoint) SELECT r.id,c.sandbox_lineage_id,'supervised',zeroblob(16),'running','/tmp/receipts.sock' FROM run r JOIN sandbox_local_control c ON c.sandbox_id=r.sandbox_id WHERE c.sandbox_name='receipts';"
    ).await.unwrap();
    store.write.execute_raw(statement("UPDATE sandbox_local_control SET jail_limits_requested=? WHERE sandbox_name='receipts'", vec![wire::encode(&requested).unwrap().into()])).await.unwrap();
    assert_eq!(
        store.inspect(&locator).await.unwrap().jail_limits_applied,
        None
    );
    store
        .write
        .execute_raw(statement(
            "UPDATE supervisor_run SET jail_limits_applied=? WHERE runtime_boot_id=zeroblob(16)",
            vec![wire::encode(&applied).unwrap().into()],
        ))
        .await
        .unwrap();
    assert_eq!(
        store.inspect(&locator).await.unwrap().jail_limits_applied,
        Some(applied)
    );
    store.write.execute_unprepared(
        "UPDATE supervisor_run SET terminal_at=CURRENT_TIMESTAMP, terminal_disposition='stopped';
         UPDATE run SET status='Terminated', terminated_at=CURRENT_TIMESTAMP;
         INSERT INTO run (sandbox_id,pid,status) SELECT id,502,'Running' FROM sandbox WHERE name='receipts';
         INSERT INTO supervisor_run (run_id,sandbox_lineage_id,control_mode,runtime_boot_id,observed_lifecycle,agent_endpoint) SELECT r.id,c.sandbox_lineage_id,'supervised',X'01010101010101010101010101010101','preparing','/tmp/receipts.sock' FROM run r JOIN sandbox_local_control c ON c.sandbox_id=r.sandbox_id WHERE r.pid=502;"
    ).await.unwrap();
    let new_boot = store.inspect(&locator).await.unwrap();
    assert_eq!(new_boot.runtime_boot_id, Some(RuntimeBootId([1; 16])));
    assert_eq!(new_boot.jail_limits_requested, requested);
    assert_eq!(new_boot.jail_limits_applied, None);
}

#[tokio::test]
async fn jailed_snapshot_inventory_keeps_only_guest_binding_names_for_the_confirmed_boot() {
    let (_directory, store) = store().await;
    store.write.execute_unprepared(
        "INSERT INTO sandbox (name,config,status,ephemeral) VALUES ('cut','{}','Running',0);
         INSERT INTO run (sandbox_id,pid,status) SELECT id,501,'Running' FROM sandbox WHERE name='cut';
         INSERT INTO supervisor_run (run_id,sandbox_lineage_id,control_mode,runtime_boot_id,observed_lifecycle,agent_endpoint,jail_plan_digest)
         SELECT r.id,c.sandbox_lineage_id,'supervised',zeroblob(16),'running','cut.sock',zeroblob(32)
         FROM run r JOIN sandbox_local_control c ON c.sandbox_id=r.sandbox_id;"
    ).await.unwrap();
    let sandbox_id: i32 = store
        .read
        .query_one_raw(statement("SELECT id FROM sandbox WHERE name='cut'", vec![]))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "id")
        .unwrap();
    let publish = |value: serde_json::Value| {
        let write = store.write.clone();
        async move {
            let json = value.to_string();
            write
                .execute_raw(statement(
                    "UPDATE sandbox SET active_config=? WHERE id=?",
                    vec![json.clone().into(), sandbox_id.into()],
                ))
                .await?;
            microsandbox_db::jailed_bindings::record_for_sandbox(&write, sandbox_id, &json).await
        }
    };
    let inventory = || async {
        let row = store.read.query_one_raw(statement(
            "SELECT jail_binding_names,jail_binding_generation FROM supervisor_run WHERE runtime_boot_id=zeroblob(16)", vec![])).await.unwrap().unwrap();
        (
            row.try_get::<Option<String>>("", "jail_binding_names")
                .unwrap(),
            row.try_get::<i64>("", "jail_binding_generation").unwrap(),
        )
    };
    let config = serde_json::json!({"network":{"secrets":{"secrets":[
        {"env_var":"GUEST_B","source":{"env":"host-only-name"}},
        {"env_var":"GUEST_A","value":"unit-test-only-inline"}]}}});
    // Direct publication and a corrupt or incomplete jailed publication must not assert facts.
    publish(config.clone()).await.unwrap();
    assert_eq!(inventory().await, (None, 0));
    store.write.execute_unprepared("UPDATE sandbox_local_control SET preferred_control_mode='supervised',isolation_profile='linux-jail-v1' WHERE sandbox_name='cut'").await.unwrap();
    publish(serde_json::json!({"network":123})).await.unwrap();
    assert_eq!(inventory().await, (None, 1));
    publish(config).await.unwrap();
    let expected = (Some(r#"["GUEST_B","GUEST_A"]"#.to_string()), 2);
    assert_eq!(inventory().await, expected);
    // Clearing active_config on exit must preserve the sealed order without another generation.
    store
        .write
        .execute_unprepared("UPDATE sandbox SET active_config=NULL WHERE name='cut'")
        .await
        .unwrap();
    assert_eq!(inventory().await, expected);

    // Exercise the real intake, scheduling and effect fences, not only the SQL projection.
    store
        .accept_scoped_mutation(
            "snapshot.create",
            crate::new_supervisor_request_id(),
            None,
            &SandboxLocator::Name { name: "cut".into() },
            b"fixture",
        )
        .await
        .unwrap();
    let claim = store.claim_next_operation().await.unwrap().unwrap();
    assert!(store.begin_snapshot_bindings(&claim).await.is_err());
    store.mark_effect_issued(&claim.effect_id).await.unwrap();
    assert!(store.begin_snapshot_bindings(&claim).await.is_err()); // not yet attested
    let values =
        wire::encode(&microsandbox_protocol::supervisor::JailLimitRequest::default()).unwrap();
    store
        .write
        .execute_raw(statement(
            "UPDATE supervisor_run SET jail_limits_applied=?",
            vec![values.into()],
        ))
        .await
        .unwrap();
    let stale = store.begin_snapshot_bindings(&claim).await.unwrap();
    publish(serde_json::json!({"network":{"secrets":{"secrets":[{"env_var":"ROTATED","value":"never-in-receipt"}]}}})).await.unwrap();
    let digest = format!("sha256:{}", "ab".repeat(32));
    assert!(
        store
            .finish_snapshot_bindings(&claim, stale, &digest)
            .await
            .is_err()
    );
    assert_eq!(
        scalar_u64(
            &store.read,
            "SELECT count(*) AS value FROM supervisor_jailed_snapshot_receipt"
        )
        .await
        .unwrap(),
        0
    );
    let confirmed = store.begin_snapshot_bindings(&claim).await.unwrap();
    store
        .finish_snapshot_bindings(&claim, confirmed, &digest)
        .await
        .unwrap();
    let row=store.read.query_one_raw(statement("SELECT descriptor_digest,binding_names,binding_generation FROM supervisor_jailed_snapshot_receipt WHERE operation_id=?",vec![claim.operation_id.0.to_vec().into()])).await.unwrap().unwrap();
    assert_eq!(
        row.try_get::<String>("", "descriptor_digest").unwrap(),
        digest
    );
    assert_eq!(
        row.try_get::<String>("", "binding_names").unwrap(),
        r#"["ROTATED"]"#
    );
    assert_eq!(row.try_get::<i64>("", "binding_generation").unwrap(), 3);
}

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

    // An explicit downgrade is forbidden by lineage identity even without
    // any sparse limit overrides, not merely because today's host lacks a jailer.
    for control_mode in [
        None,
        Some(LocalControlMode::Direct),
        Some(LocalControlMode::Supervised),
    ] {
        let start = mutation(StartSandboxIntent {
            sandbox: locator.clone(),
            control_mode,
            isolation_profile: Some("none".into()),
        });
        assert!(matches!(
            store
                .accept_start(&start, &wire::encode(&start).unwrap())
                .await,
            Err(SupervisorServiceError::Conflict(_))
        ));
    }
    assert_no_admission(&store, revision, 1).await;
    assert_eq!(
        store.inspect(&locator).await.unwrap().isolation_profile,
        "linux-jail-v1"
    );

    // Termination/removal remain available: refusing a launch must not strand cleanup.
    let remove = mutation(SandboxActionIntent { sandbox: locator });
    store
        .accept_action("sandbox.remove", &remove, &wire::encode(&remove).unwrap())
        .await
        .unwrap();
}
