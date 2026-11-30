//! A retry must never turn a required limit into an ordinary launch on an old supervisor.

use microsandbox_supervisor_client::*;

fn submit<T>(intent: T) -> MutationSubmission<T> {
    let mut id = [1; 16];
    id[6] = 0x70;
    id[8] = 0x80;
    MutationSubmission {
        durable: DurableMutation {
            mutation: Mutation {
                supervisor_request_id: SupervisorRequestId(id),
                expected_catalog_revision: None,
                intent,
            },
            input_requirements: vec![],
        },
        transient_inputs: None,
    }
}

#[test]
fn create_and_restore_pin_the_required_opcode_and_retain_explicit_values() {
    for (limits, suffix) in [
        (JailLimitRequest::default(), ""),
        (
            JailLimitRequest {
                runtime_scratch_mib: Some(32),
                max_open_files: Some(8192),
                ..Default::default()
            },
            ".limited",
        ),
        (
            JailLimitRequest {
                disk_read_bytes_per_sec: Some(1 << 34),
                disk_read_iops: Some(8192),
                ..Default::default()
            },
            ".limited",
        ),
        // Explicit zero is not omission: only admission may reject it.
        (
            JailLimitRequest {
                max_tasks: Some(0),
                ..Default::default()
            },
            ".limited",
        ),
    ] {
        for profile in ["linux-jail-v1", "none"] {
            let create_options = SandboxCreateOptions {
                jail_limits: limits,
                ..Default::default()
            };
            let spec = VersionedDocument {
                schema_generation: 1,
                cbor: vec![0xa0],
            };
            let create = CreateSandbox(submit(CreateSandboxIntent {
                sandbox_lineage_id: SandboxLineageId([1; 16]),
                name: "compiler".into(),
                spec: spec.clone(),
                create_options: create_options.clone(),
                isolation_profile: profile.into(),
            }))
            .message();
            let restore = RestoreSnapshot(submit(RestoreSnapshotIntent {
                sandbox_lineage_id: SandboxLineageId([1; 16]),
                name: "compiler".into(),
                options: spec,
                create_options,
                isolation_profile: profile.into(),
            }))
            .message();
            if profile == "none" && !limits.is_empty() {
                assert!(create.is_err() && restore.is_err());
                continue;
            }
            let (create, restore) = (create.unwrap(), restore.unwrap());
            assert_eq!(create.message_type, format!("sandbox.create{suffix}"));
            assert_eq!(restore.message_type, format!("snapshot.restore{suffix}"));
            let c: MutationSubmission<CreateSandboxIntent> =
                microsandbox_protocol::wire::decode_record(&create.payload).unwrap();
            let r: MutationSubmission<RestoreSnapshotIntent> =
                microsandbox_protocol::wire::decode_record(&restore.payload).unwrap();
            assert_eq!(c.durable.mutation.intent.create_options.jail_limits, limits);
            assert_eq!(r.durable.mutation.intent.create_options.jail_limits, limits);
        }
    }
}
