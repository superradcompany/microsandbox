//! Shared Rust/TypeScript bytes for supervisor-owned option records.

use microsandbox_protocol::{
    supervisor::{ForkSandboxOptions, ModifySandboxIntent, SnapshotCaptureOptions},
    wire,
};
use microsandbox_types::GuestFlush;
use serde_json::json;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn fixture(name: &str) -> Vec<u8> {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!(
        "../../../packages/protocol-fixtures/supervisor-typed-options-v1.json"
    ))
    .unwrap();
    fixtures[name]
        .as_str()
        .unwrap()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn typescript_construction_preserves_ip_addresses_resource_authority_and_workload() {
    use microsandbox_protocol::supervisor::{
        InitialWorkload, OriginalCommand, RestoreSource, SandboxConstruction,
    };
    let decoded: SandboxConstruction = wire::decode_record(&fixture("construction")).unwrap();
    let interface = decoded.spec.network.interface.as_ref().unwrap();
    assert_eq!(interface.ipv4_address.unwrap().to_string(), "172.16.0.6");
    assert_eq!(
        interface.ipv6_address.unwrap().to_string(),
        "fd42:6d73:62:1::2"
    );
    assert!(decoded.resources.inherit);
    assert!(!decoded.resources.allow_missing);
    assert_eq!(decoded.resources.mapped, ["/data"]);
    assert_eq!(decoded.workload, InitialWorkload::Background);
    assert_eq!(
        decoded.original_command,
        OriginalCommand::Restore { command: None }
    );
    let restore = decoded.restore.as_ref().unwrap();
    assert_eq!(
        restore.source,
        RestoreSource::Id {
            value: "parity:full".into()
        }
    );
    assert!(restore.cow_memory && !restore.disk_only);
    let roundtrip: SandboxConstruction =
        wire::decode_record(&wire::encode(&decoded).unwrap()).unwrap();
    assert_eq!(
        roundtrip.spec.network.interface,
        decoded.spec.network.interface
    );
}

#[test]
fn snapshot_capture_matches_typescript_and_preserves_every_option() {
    let bytes = fixture("snapshot_capture");
    let decoded: SnapshotCaptureOptions = wire::decode_record(&bytes).unwrap();
    assert_eq!(decoded.guest_flush, GuestFlush::Required);
    assert_eq!(decoded.name, "checkpoint");
    assert_eq!(decoded.group.as_deref(), Some("nightly"));
    assert_eq!(decoded.dest_dir.as_deref(), Some("/var/tmp/snapshots"));
    assert_eq!(decoded.labels, [("purpose".into(), "restore-test".into())]);
    assert!(decoded.force && decoded.record_integrity && decoded.full);
    assert_eq!(wire::encode(&decoded).unwrap(), bytes);
}

#[test]
fn fork_options_match_typescript_without_an_inner_document() {
    let bytes = fixture("fork_options");
    let decoded: ForkSandboxOptions = wire::decode_record(&bytes).unwrap();
    assert_eq!(decoded.guest_flush, GuestFlush::Skip);
    assert!(!decoded.record_integrity);
    assert_eq!(wire::encode(&decoded).unwrap(), bytes);
}

#[test]
fn capture_rejects_missing_fields_and_discarded_private_document_wrappers() {
    for value in [json!({}), json!({"schema_generation":1,"cbor":[160]})] {
        assert!(
            wire::decode_record::<SnapshotCaptureOptions>(&wire::encode(&value).unwrap()).is_err()
        );
    }
    let decoded: SnapshotCaptureOptions =
        wire::decode_record(&fixture("snapshot_capture")).unwrap();
    let mut value = serde_json::to_value(decoded).unwrap();
    value["source_sandbox"] = json!("different-target");
    assert!(wire::decode_record::<SnapshotCaptureOptions>(&wire::encode(&value).unwrap()).is_err());
}

#[test]
fn unknown_modification_policy_is_rejected_by_the_request_decoder() {
    let value = json!({
        "sandbox":{"kind":"name","name":"target"},
        "patch":{"schema_generation":1,"cbor":[160]},
        "apply_policy":"silently_restart"
    });
    assert!(wire::decode_record::<ModifySandboxIntent>(&wire::encode(&value).unwrap()).is_err());
}

#[test]
fn destination_validation_does_not_resolve_or_touch_the_filesystem() {
    let mut options: SnapshotCaptureOptions =
        wire::decode_record(&fixture("snapshot_capture")).unwrap();
    options.dest_dir = None;
    assert!(options.validate());
    options.dest_dir = Some("relative/snapshots".into());
    assert!(!options.validate());
    options.dest_dir = Some("/tmp/snapshot\0hidden".into());
    assert!(!options.validate());
    let absolute = std::env::temp_dir().join("nonexistent-supervisor-capture-test");
    options.dest_dir = Some(absolute.to_str().unwrap().into());
    assert!(options.validate());
}

#[test]
fn snapshot_create_extensions_stay_backward_compatible_on_wire() {
    use microsandbox_protocol::supervisor::{
        CreateSnapshotIntent, CreateSnapshotResult, SandboxLocator, SnapshotCaptureMode,
        SnapshotHeadUpdate, SnapshotHeadUpdateReason,
    };

    let options: SnapshotCaptureOptions =
        wire::decode_record(&fixture("snapshot_capture")).unwrap();
    let legacy_intent = json!({
        "sandbox": {"kind": "name", "name": "box"},
        "options": options,
    });
    let decoded: CreateSnapshotIntent =
        wire::decode_record(&wire::encode(&legacy_intent).unwrap()).unwrap();
    assert_eq!(decoded.capture_mode, SnapshotCaptureMode::Legacy);
    // Legacy mode is omitted on wire so legacy peers receive unchanged keys.
    let reencoded: serde_json::Value =
        wire::decode_record(&wire::encode(&decoded).unwrap()).unwrap();
    assert!(reencoded.get("capture_mode").is_none());

    for mode in [
        SnapshotCaptureMode::NewGroup,
        SnapshotCaptureMode::ExistingGroup,
    ] {
        let intent = CreateSnapshotIntent {
            sandbox: SandboxLocator::Name { name: "box".into() },
            options: options.clone(),
            capture_mode: mode,
        };
        let roundtrip: CreateSnapshotIntent =
            wire::decode_record(&wire::encode(&intent).unwrap()).unwrap();
        assert_eq!(roundtrip.capture_mode, mode);
    }

    let legacy_result = json!({"artifact_path": "/tmp/snap"});
    let decoded_result: CreateSnapshotResult =
        wire::decode_record(&wire::encode(&legacy_result).unwrap()).unwrap();
    assert_eq!(decoded_result.artifact_path, "/tmp/snap");
    assert!(decoded_result.head_update.is_none());

    let enriched = CreateSnapshotResult {
        artifact_path: "/tmp/snap".into(),
        head_update: Some(SnapshotHeadUpdate {
            group: "nightly".into(),
            previous: None,
            head: Some("snap-1".into()),
            reason: SnapshotHeadUpdateReason::Initialized,
            changed: true,
        }),
    };
    let roundtrip_result: CreateSnapshotResult =
        wire::decode_record(&wire::encode(&enriched).unwrap()).unwrap();
    assert_eq!(roundtrip_result, enriched);
}
