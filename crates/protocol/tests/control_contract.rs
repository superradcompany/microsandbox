//! Control conformance fixtures and adversarial checked-decoder boundaries.

use std::path::PathBuf;

use ciborium::Value;
use microsandbox_protocol::{
    codec::{self, MAX_FRAME_SIZE},
    control::*,
    message::{Message, MessageType, PROTOCOL_VERSION},
    wire::{self, Envelope, WireError},
};
use serde_json::{Value as JsonValue, json};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn bytes(value: &Value) -> Vec<u8> {
    wire::encode(value).unwrap()
}

fn field(name: &str, value: Value) -> (Value, Value) {
    (Value::Text(name.into()), value)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn case(name: &str, envelope: Envelope, id: u32, flags: u8) -> JsonValue {
    raw_case(name, envelope.frame(id, flags).unwrap())
}

fn raw_case(name: &str, raw: codec::RawFrame) -> JsonValue {
    let envelope = Envelope::decode(&raw.body).unwrap();
    let mut frame = Vec::new();
    codec::encode_raw_to_buf(&raw, &mut frame).unwrap();
    json!({
        "name": name, "generation": envelope.v, "type": envelope.t,
        "id": raw.id, "flags": raw.flags, "payload_hex": hex(&envelope.p),
        "envelope_hex": hex(&raw.body), "frame_hex": hex(&frame),
    })
}

fn fixtures() -> JsonValue {
    let hello = ControlHello {
        min_generation: 1,
        max_generation: 1,
        ..Default::default()
    };
    let welcome = ControlWelcome::negotiate(&hello, DEFAULT_MAX_IN_FLIGHT).unwrap();
    let mut cases = vec![
        case(
            "hello",
            Envelope::new(1, "control.hello", &hello).unwrap(),
            0,
            0,
        ),
        case(
            "welcome",
            Envelope::new(1, "control.welcome", &welcome).unwrap(),
            0,
            1,
        ),
    ];
    for (name, request) in [
        ("capabilities", ControlRequest::Capabilities),
        ("memory_query", ControlRequest::MemoryState),
        ("cpu_query", ControlRequest::CpuState),
        (
            "memory_target",
            ControlRequest::MemoryTarget { total_mib: 2048 },
        ),
        (
            "memory_target_u64",
            ControlRequest::MemoryTarget {
                total_mib: u64::MAX,
            },
        ),
        ("cpu_target", ControlRequest::CpuTarget { online: 2 }),
        (
            "secrets_update",
            ControlRequest::SecretsUpdate {
                changes: vec![
                    SecretChange::Rotate {
                        name: "TEST_KEY".into(),
                        value: SecretValue("fixture-only".into()),
                    },
                    SecretChange::Remove {
                        name: "OLD_KEY".into(),
                    },
                    SecretChange::SetAllowedHosts {
                        name: "TEST_KEY".into(),
                        hosts: vec!["example.test".into()],
                    },
                ],
            },
        ),
    ] {
        cases.push(case(name, request.envelope(1).unwrap(), 17, 0));
    }
    cases.push(case(
        "capabilities_result",
        Envelope::new(
            1,
            "control.capabilities.result",
            &Capabilities {
                root_disk_grow: false,
                cpu_resize: true,
                memory_resize: true,
                secrets_update: false,
            },
        )
        .unwrap(),
        17,
        1,
    ));
    cases.push(case(
        "memory_state",
        Envelope::new(
            1,
            "control.memory.state",
            &MemoryState {
                boot_mib: 512,
                target_mib: 2048,
                current_mib: 1024,
                max_mib: 4096,
            },
        )
        .unwrap(),
        17,
        1,
    ));
    cases.push(case(
        "memory_state_u64",
        Envelope::new(
            1,
            "control.memory.state",
            &MemoryState {
                boot_mib: 1,
                target_mib: (1u64 << 53) + 1,
                current_mib: 0,
                max_mib: u64::MAX,
            },
        )
        .unwrap(),
        17,
        1,
    ));
    cases.push(case(
        "cpu_state",
        Envelope::new(
            1,
            "control.cpu.state",
            &CpuState {
                possible: 4,
                requested_online: 2,
                actual_online: 1,
                enforced: 2,
            },
        )
        .unwrap(),
        17,
        1,
    ));
    cases.push(case(
        "secrets_complete",
        Envelope::new(
            1,
            "control.secrets.result",
            &SecretsResult::Complete { applied_count: 3 },
        )
        .unwrap(),
        17,
        1,
    ));
    cases.push(case(
        "secrets_failed",
        Envelope::new(
            1,
            "control.secrets.result",
            &SecretsResult::Failed {
                applied_count: 1,
                failed_index: 1,
                error: ControlError::rejected("unknown_secret", "unknown secret"),
            },
        )
        .unwrap(),
        17,
        1,
    ));
    for code in [
        "invalid_handshake",
        "unsupported_generation",
        "invalid_request",
        "unsupported_operation",
        "busy",
        "unknown_secret",
        "invalid_secret_hosts",
        "internal",
    ] {
        let id = if matches!(code, "invalid_handshake" | "unsupported_generation") {
            0
        } else {
            17
        };
        cases.push(case(
            code,
            Envelope::new(
                1,
                "control.error",
                &ControlError::rejected(code, "operation rejected"),
            )
            .unwrap(),
            id,
            1,
        ));
    }
    cases.push(case(
        "unknown_error_effect",
        Envelope::new(
            1,
            "control.error",
            &ControlError {
                code: "future_error".into(),
                message: "result unavailable".into(),
                effect: ErrorEffect::Unknown,
            },
        )
        .unwrap(),
        17,
        1,
    ));
    let future_memory = Value::Map(vec![
        field("boot_mib", 512u64.into()),
        field("target_mib", 2048u64.into()),
        field("current_mib", 1024u64.into()),
        field("max_mib", 4096u64.into()),
        field(
            "future",
            Value::Map(vec![field("opaque", Value::Bytes(vec![0, 255]))]),
        ),
    ]);
    let envelope = Envelope::new(1, "control.memory.state", &future_memory).unwrap();
    cases.push(case(
        "memory_state_future_payload_field",
        envelope.clone(),
        17,
        1,
    ));
    // A checked envelope view drops extension fields. Pin the original body
    // separately so cross-language raw forwarding must preserve both layers.
    cases.push(raw_case(
        "memory_state_future_envelope_field",
        codec::RawFrame {
            id: 17,
            flags: 1,
            body: bytes(&Value::Map(vec![
                field("v", 1u64.into()),
                field("t", envelope.t.into()),
                field("p", Value::Bytes(envelope.p)),
                field("future", Value::Bytes(vec![1, 0, 255])),
            ])),
        },
    ));
    json!({"protocol": "msb.control", "generation": 1, "cases": cases})
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn generation_one_bytes_match_cross_language_fixtures() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/control-v1.json");
    let actual = fixtures();
    if std::env::var_os("UPDATE_CONTROL_FIXTURES").is_some() {
        // Only a source checkout can update the shared corpus. Packaged tests
        // read their exact local copy and must not create files outside the crate.
        let shared = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../packages/protocol-fixtures/control-v1.json");
        assert!(shared.is_file(), "update fixtures from a source checkout");
        let encoded = format!("{}\n", serde_json::to_string_pretty(&actual).unwrap());
        std::fs::write(&shared, &encoded).unwrap();
        std::fs::write(&path, &encoded).unwrap();
    }
    let expected: JsonValue = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        actual, expected,
        "control wire bytes changed; review compatibility before updating fixtures"
    );
}

#[test]
fn neutral_envelope_preserves_existing_agent_encoding() {
    // Agent resource observations deliberately introduce generation 11. The neutral envelope
    // must still preserve every previous generation's framing and payload byte-for-byte.
    for generation in 1..=PROTOCOL_VERSION {
        let mut original = Message::with_payload(
            MessageType::ExecStdin,
            42,
            &microsandbox_protocol::exec::ExecStdin {
                data: b"input\0\xff".to_vec(),
            },
        )
        .unwrap();
        original.v = generation;
        let neutral = Envelope {
            v: original.v,
            t: original.t.as_str().into(),
            p: original.p.clone(),
        };
        let mut agent_bytes = Vec::new();
        codec::encode_to_buf(&original, &mut agent_bytes).unwrap();
        let mut neutral_bytes = Vec::new();
        codec::encode_raw_to_buf(
            &neutral.frame(original.id, original.flags).unwrap(),
            &mut neutral_bytes,
        )
        .unwrap();
        assert_eq!(agent_bytes, neutral_bytes, "agent generation {generation}");
    }
    assert_eq!(
        CONTROL_GENERATION, 3,
        "agent observations must not bump control generation beyond the current control surface"
    );
}

#[test]
fn checked_decoder_rejects_trailing_and_duplicate_keys() {
    let duplicate = bytes(&Value::Map(vec![
        field("total_mib", 1u64.into()),
        field("total_mib", 2u64.into()),
    ]));
    assert_eq!(
        wire::decode_record::<MemoryTarget>(&duplicate),
        Err(WireError::DuplicateKey)
    );
    let mut trailing = wire::encode(&MemoryTarget { total_mib: 1 }).unwrap();
    trailing.push(0);
    assert_eq!(
        wire::decode_record::<MemoryTarget>(&trailing),
        Err(WireError::InvalidCbor)
    );
}

#[test]
fn checked_decoder_ignores_future_fields_but_rejects_duplicate_unknown_keys() {
    let future = field(
        "future",
        Value::Map(vec![(Value::Integer(1.into()), Value::Bytes(vec![0, 255]))]),
    );
    let valid = bytes(&Value::Map(vec![
        field("total_mib", 2048u64.into()),
        future.clone(),
    ]));
    assert_eq!(
        wire::decode_record::<MemoryTarget>(&valid)
            .unwrap()
            .total_mib,
        2048
    );
    let duplicate = bytes(&Value::Map(vec![
        field("total_mib", 1u64.into()),
        future.clone(),
        future,
    ]));
    assert_eq!(
        wire::decode_record::<MemoryTarget>(&duplicate),
        Err(WireError::DuplicateKey)
    );
}

#[test]
fn pinned_future_fields_decode_as_checked_memory_and_survive_raw_forwarding() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/control-v1.json");
    let fixtures: JsonValue = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    for name in [
        "memory_state_future_payload_field",
        "memory_state_future_envelope_field",
    ] {
        let fixture = fixtures["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|fixture| fixture["name"] == name)
            .expect("the future-field case must be pinned");
        let packet = fixture["frame_hex"].as_str().unwrap();
        let mut input = (0..packet.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&packet[index..index + 2], 16).unwrap())
            .collect();
        let frame = codec::try_decode_raw_from_buf(&mut input).unwrap().unwrap();
        assert!(input.is_empty());
        let envelope = Envelope::decode(&frame.body).unwrap();
        assert_eq!(
            envelope.payload::<MemoryState>().unwrap(),
            MemoryState {
                boot_mib: 512,
                target_mib: 2048,
                current_mib: 1024,
                max_mib: 4096,
            }
        );
        let mut forwarded = Vec::new();
        codec::encode_raw_to_buf(&frame, &mut forwarded).unwrap();
        assert_eq!(hex(&forwarded), packet);
        if name == "memory_state_future_envelope_field" {
            assert_ne!(envelope.encode().unwrap(), frame.body);
        }
    }
}

#[test]
fn unsigned_fields_reject_negative_floats_strings_and_overflow() {
    for value in [
        Value::Integer((-1).into()),
        Value::Float(1.0),
        Value::Text("1".into()),
        Value::Bool(true),
    ] {
        let encoded = bytes(&Value::Map(vec![field("total_mib", value)]));
        assert!(wire::decode_record::<MemoryTarget>(&encoded).is_err());
    }
    let encoded = bytes(&Value::Map(vec![field(
        "online",
        (u32::MAX as u64 + 1).into(),
    )]));
    assert!(wire::decode_record::<CpuTarget>(&encoded).is_err());
    let encoded = wire::encode(&MemoryTarget {
        total_mib: u64::MAX,
    })
    .unwrap();
    assert_eq!(
        wire::decode_record::<MemoryTarget>(&encoded)
            .unwrap()
            .total_mib,
        u64::MAX
    );
}

#[test]
fn handshake_limits_and_generation_are_validated_in_both_directions() {
    let mut hello = ControlHello {
        max_generation: 7,
        max_frame_size: 8192,
        max_in_flight: 8,
        ..Default::default()
    };
    let welcome = ControlWelcome::negotiate(&hello, 4).unwrap();
    assert_eq!(
        (
            welcome.generation,
            welcome.max_frame_size,
            welcome.max_in_flight
        ),
        (3, 8192, 4)
    );
    welcome.validate_for(&hello).unwrap();
    let mut bad = welcome.clone();
    bad.max_frame_size = 16384;
    assert!(bad.validate_for(&hello).is_err());
    bad = welcome.clone();
    bad.max_in_flight = 9;
    assert!(bad.validate_for(&hello).is_err());
    bad = welcome;
    bad.generation = 8;
    assert!(bad.validate_for(&hello).is_err());
    hello.min_generation = 4;
    assert_eq!(
        ControlWelcome::negotiate(&hello, 64).unwrap_err().code,
        "unsupported_generation"
    );
    for maximum in [0, 4095, MAX_FRAME_SIZE + 1] {
        let offer = ControlHello {
            max_frame_size: maximum,
            ..Default::default()
        };
        assert_eq!(offer.validate().unwrap_err().code, "invalid_handshake");
    }
}

#[test]
fn hello_keeps_the_unambiguous_zero_prefix() {
    let envelope = Envelope::new(1, "control.hello", &ControlHello::default()).unwrap();
    let mut encoded = Vec::new();
    codec::encode_raw_to_buf(&envelope.frame(0, 0).unwrap(), &mut encoded).unwrap();
    assert_eq!(encoded[0], 0);
    assert!(encoded.len() - 4 <= MAX_HANDSHAKE_FRAME_SIZE as usize);
    assert_eq!(Envelope::decode(&encoded[9..]).unwrap().t, "control.hello");
}

#[test]
fn duplicate_secret_entry_is_rejected_before_dispatch() {
    let change = Value::Map(vec![
        field("change", "rotate".into()),
        field("name", "KEY".into()),
        field("value", "first".into()),
        field("value", "second".into()),
    ]);
    let envelope = Envelope {
        v: 1,
        t: "control.secrets.update".into(),
        p: bytes(&Value::Map(vec![field(
            "changes",
            Value::Array(vec![change]),
        )])),
    };
    assert!(matches!(
        ControlRequest::from_envelope(&envelope),
        Err(WireError::DuplicateKey)
    ));
}

#[test]
fn error_diagnostics_do_not_contain_secret_payloads() {
    let secret = "fixture-sensitive-value";
    let request = ControlRequest::SecretsUpdate {
        changes: vec![SecretChange::Rotate {
            name: "TEST_KEY".into(),
            value: SecretValue(secret.into()),
        }],
    };
    assert!(!format!("{request:?}").contains(secret));
    let envelope = request.envelope(1).unwrap();
    assert!(!format!("{envelope:?}").contains(secret));
    let invalid = bytes(&Value::Map(vec![field(
        "online",
        Value::Text(secret.into()),
    )]));
    assert!(
        !format!(
            "{}",
            wire::decode_record::<CpuTarget>(&invalid).unwrap_err()
        )
        .contains(secret)
    );
}

#[test]
fn legacy_json_spelling_and_optional_discovery_are_preserved() {
    assert_eq!(
        serde_json::to_string(&ControlRequest::MemoryTarget { total_mib: 2048 }).unwrap(),
        r#"{"op":"memory_target","total_mib":2048}"#
    );
    let old: JsonControlResponse = serde_json::from_str(r#"{"ok":true,"capabilities":{"cpu_resize":true,"memory_resize":false,"secrets_update":false}}"#).unwrap();
    assert!(old.control_protocols.is_none());
    let new = JsonControlResponse {
        control_protocols: Some(vec!["json".into(), "cbor".into()]),
        ..old
    };
    let encoded = serde_json::to_value(new).unwrap();
    assert_eq!(encoded["control_protocols"], json!(["json", "cbor"]));
    assert!(encoded.get("memory").is_none());
}

#[test]
fn envelope_requires_a_byte_string_and_preserves_unknown_names() {
    let invalid = bytes(&Value::Map(vec![
        field("v", 1u64.into()),
        field("t", "future.message".into()),
        field("p", Value::Array(vec![0u64.into()])),
    ]));
    assert!(matches!(
        Envelope::decode(&invalid),
        Err(WireError::InvalidRecord)
    ));
    let valid = bytes(&Value::Map(vec![
        field("v", 1u64.into()),
        field("t", "future.message".into()),
        field("p", Value::Bytes(vec![0xff, 0, 0x7f])),
        field("future", "untouched".into()),
    ]));
    let decoded = Envelope::decode(&valid).unwrap();
    assert_eq!(decoded.t, "future.message");
    assert_eq!(decoded.p, vec![0xff, 0, 0x7f]);
}

#[test]
fn generation_two_inventory_and_requests_are_additive() {
    let mut names = CONTROL_GENERATION_TWO_MESSAGES.to_vec();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), CONTROL_GENERATION_TWO_MESSAGES.len());
    assert!(
        names
            .iter()
            .all(|name| control_message_min_generation(name) == Some(2))
    );

    let requests = [
        Envelope::new(
            2,
            "control.checkpoint.create",
            &CheckpointCreate {
                retain_configuration: None,
                retain_configuration_block_capacity: None,
                retain_configuration_exec_limits: None,
                retain_configuration_freeze_resources: None,
                retain_configuration_storage: None,
                guest_flush: None,
                record_integrity: true,
                checkpoint_id: "full-1".into(),
                intent: CheckpointCaptureIntent::FullSnapshot,
            },
        )
        .unwrap(),
        Envelope::new(
            2,
            "control.disk.checkpoint.create",
            &DiskCheckpointCreate {
                retain_configuration: None,
                retain_configuration_block_capacity: None,
                retain_configuration_exec_limits: None,
                retain_configuration_freeze_resources: None,
                retain_configuration_storage: None,
                guest_flush: None,
                checkpoint_id: "disk-1".into(),
            },
        )
        .unwrap(),
        Envelope::new(
            2,
            "control.branch.create",
            &BranchCreate {
                guest_flush: None,
                record_integrity: false,
                branch_id: "branch-1".into(),
                child_name: "child".into(),
                memory_cache_dir: "/cache".into(),
            },
        )
        .unwrap(),
        Envelope::new(2, "control.pause", &Pause::default()).unwrap(),
        Envelope::new(2, "control.resume", &Empty {}).unwrap(),
        Envelope::new(2, "control.pause.state", &Empty {}).unwrap(),
        Envelope::new(
            2,
            "control.root-disk.grow",
            &RootDiskGrow {
                size_bytes: u64::MAX,
            },
        )
        .unwrap(),
        Envelope::new(
            2,
            "control.disk.compact",
            &DiskCompact {
                target: microsandbox_types::DiskCompactionTarget::Disk {
                    guest_path: "/data".into(),
                },
                layers: Some(u64::MAX),
                dry_run: true,
            },
        )
        .unwrap(),
    ];
    for request in requests {
        assert!(ControlOperation::from_envelope(&request, 2).is_ok());
        let mut generation_one = request;
        generation_one.v = 1;
        assert!(ControlOperation::from_envelope(&generation_one, 1).is_err());
    }
}

#[test]
fn generation_two_rejects_duplicate_nested_compaction_selectors() {
    let target = Value::Map(vec![
        field("kind", "disk".into()),
        field("guest_path", "/first".into()),
        field("guest_path", "/second".into()),
    ]);
    let envelope = Envelope {
        v: 2,
        t: "control.disk.compact".into(),
        p: bytes(&Value::Map(vec![
            field("target", target),
            field("dry_run", true.into()),
        ])),
    };
    assert_eq!(
        ControlOperation::from_envelope(&envelope, 2).unwrap_err(),
        WireError::DuplicateKey
    );
}

#[test]
fn network_modify_is_generation_gated_and_sparse() {
    let request = NetworkModify {
        modification: serde_json::from_value(json!({
            "replace": {"default_egress": "deny", "default_ingress": "deny", "rules": []},
            "ports_replace": [{
                "host_bind": "127.0.0.1", "host_port": 8080,
                "guest_port": 80, "protocol": "tcp"
            }],
            "max_tcp_connections": null,
        }))
        .unwrap(),
        outbound_proxy_password: None,
    };
    let current = Envelope::new(3, "control.network.modify", &request).unwrap();
    let ControlOperation::NetworkModify(decoded) =
        ControlOperation::from_envelope(&current, 3).unwrap()
    else {
        panic!("expected a network modification");
    };
    assert_eq!(decoded.modification.replace, request.modification.replace);
    assert_eq!(
        decoded.modification.ports_replace,
        request.modification.ports_replace
    );
    // An explicit clear survives the wire; omitted fields stay omitted.
    assert_eq!(decoded.modification.max_tcp_connections, Some(None));
    assert!(decoded.modification.max_udp_connections.is_none());
    assert!(decoded.modification.dns.is_none());

    for name in ["control.network.modify", "control.network.modify.result"] {
        assert_eq!(control_message_min_generation(name), Some(3));
    }
    for retired in [
        "control.network.policy.update",
        "control.network.ports.update",
    ] {
        assert_eq!(control_message_min_generation(retired), None);
    }
    let old = Envelope::new(2, "control.network.modify", &request).unwrap();
    assert!(ControlOperation::from_envelope(&old, 2).is_err());

    // Unknown top-level extension values stay opaque.
    let mut extended = wire::decode_value(&current.p).unwrap();
    let Value::Map(fields) = &mut extended else {
        unreachable!()
    };
    fields.push(field("future", Value::Map(vec![(1.into(), 2.into())])));
    let extension = Envelope::new(3, "control.network.modify", &extended).unwrap();
    assert!(ControlOperation::from_envelope(&extension, 3).is_ok());

    // Unknown modification fields are rejected rather than silently ignored.
    let unknown = Envelope::new(
        3,
        "control.network.modify",
        &json!({"modification": {"future_setting": true}}),
    )
    .unwrap();
    assert!(ControlOperation::from_envelope(&unknown, 3).is_err());
}

#[test]
fn network_modify_rejects_duplicate_keys_at_any_depth() {
    let rule = |extra: Option<(Value, Value)>| {
        let mut destination = vec![field("domain", "example.com".into())];
        destination.extend(extra);
        Value::Map(vec![
            field("direction", "egress".into()),
            field("action", "allow".into()),
            field("destination", Value::Map(destination)),
        ])
    };
    let payload = |rule: Value, port: Vec<(Value, Value)>| {
        Value::Map(vec![field(
            "modification",
            Value::Map(vec![
                field(
                    "replace",
                    Value::Map(vec![
                        field("default_egress", "deny".into()),
                        field("default_ingress", "deny".into()),
                        field("rules", Value::Array(vec![rule])),
                    ]),
                ),
                field("ports_replace", Value::Array(vec![Value::Map(port)])),
            ]),
        )])
    };
    let port = vec![
        field("host_bind", "127.0.0.1".into()),
        field("host_port", 8080.into()),
        field("guest_port", 80.into()),
        field("protocol", "tcp".into()),
    ];
    let valid = Envelope::new(
        3,
        "control.network.modify",
        &payload(rule(None), port.clone()),
    )
    .unwrap();
    ControlOperation::from_envelope(&valid, 3).unwrap();

    let nested = Envelope::new(
        3,
        "control.network.modify",
        &payload(
            rule(Some(field("domain", "example.org".into()))),
            port.clone(),
        ),
    )
    .unwrap();
    assert_eq!(
        ControlOperation::from_envelope(&nested, 3).unwrap_err(),
        WireError::DuplicateKey
    );

    let mut duplicate_port = port;
    duplicate_port.push(field("host_port", 9090.into()));
    let ports = Envelope::new(
        3,
        "control.network.modify",
        &payload(rule(None), duplicate_port),
    )
    .unwrap();
    assert_eq!(
        ControlOperation::from_envelope(&ports, 3).unwrap_err(),
        WireError::DuplicateKey
    );
}

#[test]
fn network_modify_password_is_redacted_and_round_trips() {
    let request = NetworkModify {
        modification: Default::default(),
        outbound_proxy_password: Some(SecretValue("sentinel-proxy-password".into())),
    };
    assert!(!format!("{request:?}").contains("sentinel-proxy-password"));
    let envelope = Envelope::new(3, "control.network.modify", &request).unwrap();
    let ControlOperation::NetworkModify(decoded) =
        ControlOperation::from_envelope(&envelope, 3).unwrap()
    else {
        panic!("expected a network modification");
    };
    assert_eq!(
        decoded.outbound_proxy_password.unwrap().0,
        "sentinel-proxy-password"
    );
}

#[test]
fn runtime_capabilities_generation_two_omits_generation_three_fields() {
    let full = RuntimeCapabilities {
        configuration_capture: true,
        network_modify: true,
        network_guest_trust: true,
        secrets_install: true,
        cpu_resize: true,
        ..Default::default()
    };

    let gen3_env = Envelope::new(3, "control.capabilities.result", &full).unwrap();
    let Value::Map(gen3_fields) = wire::decode_value(&gen3_env.p).unwrap() else {
        panic!("expected CBOR map");
    };
    assert!(gen3_fields.contains(&field("network_modify", Value::Bool(true))));
    assert!(gen3_fields.contains(&field("network_guest_trust", Value::Bool(true))));
    assert!(gen3_fields.contains(&field("secrets_install", Value::Bool(true))));

    let gen2_env = Envelope::new(2, "control.capabilities.result", &full.generation_two()).unwrap();
    let Value::Map(gen2_fields) = wire::decode_value(&gen2_env.p).unwrap() else {
        panic!("expected CBOR map");
    };
    assert!(
        !gen2_fields
            .iter()
            .any(|(k, _)| matches!(k, Value::Text(name) if name == "network_modify" || name == "network_guest_trust" || name == "secrets_install"))
    );
    assert!(gen2_fields.contains(&field("configuration_capture", Value::Bool(true))));
    assert!(gen2_fields.contains(&field("cpu_resize", Value::Bool(true))));
}

fn secret_install_request() -> SecretsInstall {
    SecretsInstall {
        runtime_boot_id: "boot".into(),
        expected_active_sha256: "active".into(),
        expected_desired_sha256: "desired".into(),
        desired_delta_json: "private-config".into(),
        caller_overrides: microsandbox_protocol::labels::CallerOverridesDelta {
            expected_sha256: None,
            delta_json: "private-overrides".into(),
        },
        batch: SecretInstallBatch {
            additions: [("TOKEN".into(), SecretValue("private-token".into()))].into(),
            changes: vec![],
        },
        set: Default::default(),
        remove: vec![],
        exec_defaults: None,
    }
}

#[test]
fn secret_install_requires_generation_three_and_redacts_the_batch() {
    let request = secret_install_request();
    for name in ["control.secrets.install", "control.secrets.installed"] {
        assert_eq!(control_message_min_generation(name), Some(3));
    }
    let old = Envelope::new(2, "control.secrets.install", &request).unwrap();
    assert!(ControlOperation::from_envelope(&old, 2).is_err());
    let current = Envelope::new(3, "control.secrets.install", &request).unwrap();
    let operation = ControlOperation::from_envelope(&current, 3).unwrap();
    assert!(!format!("{operation:?}").contains("private-"));
    let ControlOperation::SecretsInstall(decoded) = operation else {
        panic!("expected a secret install");
    };
    assert_eq!(decoded.batch.additions["TOKEN"].0, "private-token");
}

#[test]
fn secret_install_omits_absent_defaults_and_accepts_opaque_extensions() {
    let mut request = secret_install_request();
    let mut envelope = Envelope::new(3, "control.secrets.install", &request).unwrap();
    let Value::Map(mut fields) = wire::decode_value(&envelope.p).unwrap() else {
        panic!("expected install record");
    };
    assert!(
        !fields
            .iter()
            .any(|(key, _)| key.as_text() == Some("exec_defaults"))
    );

    let extension = field("future", Value::Map(vec![(1.into(), 2.into())]));
    fields.push(extension.clone());
    envelope.p = bytes(&Value::Map(fields.clone()));
    let ControlOperation::SecretsInstall(decoded) =
        ControlOperation::from_envelope(&envelope, 3).unwrap()
    else {
        panic!("expected install");
    };
    assert!(decoded.exec_defaults.is_none());
    assert_eq!(decoded.batch.additions["TOKEN"].0, "private-token");

    fields.push(extension);
    envelope.p = bytes(&Value::Map(fields));
    assert_eq!(
        ControlOperation::from_envelope(&envelope, 3).unwrap_err(),
        WireError::DuplicateKey
    );

    request.exec_defaults = Some(microsandbox_protocol::labels::ExecDefaultsUpdate {
        env_remove: vec!["OLD".into()],
        ..Default::default()
    });
    let envelope = Envelope::new(3, "control.secrets.install", &request).unwrap();
    let ControlOperation::SecretsInstall(decoded) =
        ControlOperation::from_envelope(&envelope, 3).unwrap()
    else {
        panic!("expected install");
    };
    assert_eq!(decoded.exec_defaults.unwrap().env_remove, ["OLD"]);
}

#[test]
fn secret_install_checks_required_fields_and_nested_keys() {
    let mut envelope =
        Envelope::new(3, "control.secrets.install", &secret_install_request()).unwrap();
    let Value::Map(mut fields) = wire::decode_value(&envelope.p).unwrap() else {
        panic!("expected install record");
    };
    let batch = fields
        .iter()
        .position(|(key, _)| key.as_text() == Some("batch"))
        .unwrap();
    fields.remove(batch);
    envelope.p = bytes(&Value::Map(fields.clone()));
    assert_eq!(
        ControlOperation::from_envelope(&envelope, 3).unwrap_err(),
        WireError::InvalidRecord
    );

    let token = field("TOKEN", "private-token".into());
    fields.push(field(
        "batch",
        Value::Map(vec![
            field("additions", Value::Map(vec![token.clone(), token])),
            field("changes", Value::Array(vec![])),
        ]),
    ));
    envelope.p = bytes(&Value::Map(fields));
    assert_eq!(
        ControlOperation::from_envelope(&envelope, 3).unwrap_err(),
        WireError::DuplicateKey
    );
}
