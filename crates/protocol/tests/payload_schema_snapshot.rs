//! Snapshot of core wire payload field shapes, frozen per protocol generation.
//!
//! `schema_snapshot.rs` freezes message wire names and introduction generations,
//! while this test freezes the serialized field names and wire value shapes of
//! core `agentd` and `control` payload structs. Every sample value is built
//! exhaustively (without `..Default::default()`) with optional fields populated
//! so `skip_serializing_if` fields remain visible in the snapshot.
//!
//! To re-bless after an explicitly approved, additive protocol change:
//!
//! ```text
//! UPDATE_PROTOCOL_SCHEMA=1 cargo test -p microsandbox-protocol --test payload_schema_snapshot
//! ```
//!
//! Prior-generation payload snapshots (`schema/payloads-gen-<N>.json`) are
//! immutable once shipped.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

use microsandbox_protocol::{
    bootstrap::{
        BootstrapBlockRoot, BootstrapDirMount, BootstrapDiskMount, BootstrapEnvVar,
        BootstrapFileMount, BootstrapHandoffInit, BootstrapIpv4, BootstrapIpv6,
        BootstrapMountFlags, BootstrapNetwork, BootstrapSecurityProfile, BootstrapTmpfsMount,
        GuestBootstrap,
    },
    bulk::BulkOffer,
    control::{CONTROL_PROTOCOL, ControlHello, ControlWelcome},
    core::{ClockSync, CoreError, CoreErrorKind, Ready, WorkloadFrozen},
    exec::{
        ExecDefaultsUpdateRequest, ExecDefaultsUpdated, ExecExited, ExecFailed, ExecFailureKind,
        ExecLimits, ExecOutputAck, ExecRequest, ExecResize, ExecRlimit, ExecSignal, ExecStarted,
        ExecStderr, ExecStdin, ExecStdinAck, ExecStdinError, ExecStdout,
    },
    fs::{FsData, FsReadFileRequest, FsResponse, FsResponseData, FsWriteFileRequest},
    init_observation::InitObservation,
    message::PROTOCOL_VERSION,
    resources::{CpuReadiness, MemoryReadiness, ObservedResources, ResourceObservation},
    restore_transport::{ActiveHostShareRefs, GuestFrozen, GuestReady},
    tcp::{TcpConnect, TcpData, TcpFailed},
    transport::{BulkTransportReady, LocalTransportReady, RelayLeaseReady},
};
use serde::Serialize;
use serde_json::{Map, Value, json};

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Reduce a serialized JSON value into a deterministic wire-shape descriptor.
fn wire_shape(value: &Value) -> Value {
    match value {
        Value::Null => Value::String("null".into()),
        Value::Bool(_) => Value::String("bool".into()),
        Value::Number(_) => Value::String("number".into()),
        Value::String(_) => Value::String("string".into()),
        Value::Array(items) => {
            if let Some(first) = items.first() {
                json!([wire_shape(first)])
            } else {
                json!([])
            }
        }
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), wire_shape(v));
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
    }
}

fn entry<T: Serialize>(value: &T) -> Value {
    let serialized = serde_json::to_value(value).expect("payload serializes to JSON");
    wire_shape(&serialized)
}

fn sample_exec_limits() -> ExecLimits {
    ExecLimits {
        max_executions: 128,
        input_limit: 1024 * 1024,
        output_limit: 4 * 1024 * 1024,
        stdin_chunk_size: 16 * 1024,
        output_chunk_size: 16 * 1024,
    }
}

/// Render all frozen core payload shapes as deterministic, pretty JSON.
fn render_payload_shapes() -> String {
    let exec_request = ExecRequest {
        cmd: "/bin/echo".into(),
        args: vec!["hi".into()],
        env: vec!["K=V".into()],
        cwd: Some("/".into()),
        user: Some("0:0".into()),
        tty: true,
        rows: 24,
        cols: 80,
        rlimits: vec![ExecRlimit {
            resource: "nofile".into(),
            soft: 1024,
            hard: 4096,
        }],
    };

    let ready = Ready {
        boot_time_ns: 1,
        init_time_ns: 2,
        ready_time_ns: 3,
        agent_version: "0.8.5".into(),
        bulk_transport: Some(BulkTransportReady::dual_port_v1([1; 16])),
        relay_lease: Some(RelayLeaseReady::range_lease_v1()),
        local_transport: Some(LocalTransportReady { max_format: 1 }),
        workload_transport_barrier_version: Some(2),
        exec_limits: Some(sample_exec_limits()),
        fs_inline_max_bytes: Some(256 * 1024),
    };

    let bootstrap = GuestBootstrap {
        storage_preview_oci: true,
        init_failure_ack: true,
        block_root: Some(BootstrapBlockRoot::DiskImage {
            device: "/dev/vda".into(),
            fstype: Some("ext4".into()),
        }),
        dir_mounts: vec![BootstrapDirMount {
            tag: "work".into(),
            guest_path: "/work".into(),
            flags: BootstrapMountFlags {
                readonly: true,
                noexec: true,
                nosuid: true,
                nodev: true,
            },
        }],
        file_mounts: vec![BootstrapFileMount {
            tag: "cfg".into(),
            filename: "app.json".into(),
            guest_path: "/etc/app.json".into(),
            flags: BootstrapMountFlags {
                readonly: true,
                noexec: true,
                nosuid: true,
                nodev: true,
            },
        }],
        disk_mounts: vec![BootstrapDiskMount {
            id: "data".into(),
            guest_path: "/data".into(),
            fstype: Some("ext4".into()),
            flags: BootstrapMountFlags {
                readonly: false,
                noexec: false,
                nosuid: false,
                nodev: false,
            },
        }],
        tmpfs_mounts: vec![BootstrapTmpfsMount {
            path: "/tmp".into(),
            size_mib: Some(64),
            mode: Some(0o1777),
            flags: BootstrapMountFlags {
                readonly: false,
                noexec: false,
                nosuid: false,
                nodev: false,
            },
        }],
        hostname: Some("sandbox".into()),
        host_alias: Some("host.microsandbox.internal".into()),
        network: Some(BootstrapNetwork {
            interface: "eth0".into(),
            mac: [0x02, 0, 0, 0, 0, 1],
            mtu: 1500,
            ipv4: Some(BootstrapIpv4 {
                address: Ipv4Addr::new(10, 0, 0, 2),
                prefix_len: 30,
                gateway: Ipv4Addr::new(10, 0, 0, 1),
                dns: Some(Ipv4Addr::new(10, 0, 0, 1)),
            }),
            ipv6: Some(BootstrapIpv6 {
                address: Ipv6Addr::LOCALHOST,
                prefix_len: 64,
                gateway: Ipv6Addr::LOCALHOST,
                dns: Some(Ipv6Addr::LOCALHOST),
            }),
        }),
        rlimits: vec![ExecRlimit {
            resource: "nofile".into(),
            soft: 1024,
            hard: 4096,
        }],
        user: Some("0:0".into()),
        default_cwd: Some("/".into()),
        default_env: vec![BootstrapEnvVar {
            key: "MODE".into(),
            value: "prod".into(),
        }],
        security_profile: BootstrapSecurityProfile::Restricted,
        handoff_init: Some(BootstrapHandoffInit {
            cmd: "/sbin/init".into(),
            args: vec!["--boot".into()],
            cwd: Some("/".into()),
            env: vec![BootstrapEnvVar {
                key: "INIT".into(),
                value: "1".into(),
            }],
        }),
        exec_limits: Some(sample_exec_limits()),
    };

    let payloads = json!({
        "protocol_version": PROTOCOL_VERSION,
        "payloads": {
            "ClockSync": entry(&ClockSync { unix_time_nanos: 1 }),
            "ControlHello": entry(&ControlHello {
                protocol: CONTROL_PROTOCOL.into(),
                min_generation: 1,
                max_generation: 2,
                max_frame_size: 4096,
                max_in_flight: 64,
            }),
            "ControlWelcome": entry(&ControlWelcome {
                protocol: CONTROL_PROTOCOL.into(),
                generation: 2,
                max_frame_size: 4096,
                max_in_flight: 64,
            }),
            "CoreError": entry(&CoreError {
                kind: CoreErrorKind::InvalidPayload,
                message: "invalid".into(),
                offending_type: Some("core.exec.request".into()),
                init_failure: None,
                workload_failure: None,
            }),
            "ExecDefaultsUpdateRequest": entry(&ExecDefaultsUpdateRequest {
                env_set: vec!["K=V".into()],
                env_remove: vec!["OLD".into()],
                cwd: Some("/work".into()),
                clear_cwd: true,
                validate_only: true,
            }),
            "ExecDefaultsUpdated": entry(&ExecDefaultsUpdated {}),
            "ExecExited": entry(&ExecExited { code: 0 }),
            "ExecFailed": entry(&ExecFailed {
                kind: ExecFailureKind::NotFound,
                errno: Some(2),
                errno_name: Some("ENOENT".into()),
                message: "not found".into(),
                stage: Some("execvp".into()),
            }),
            "ExecOutputAck": entry(&ExecOutputAck { consumed: 16 }),
            "ExecRequest": entry(&exec_request),
            "ExecResize": entry(&ExecResize { rows: 24, cols: 80 }),
            "ExecRlimit": entry(&ExecRlimit {
                resource: "nofile".into(),
                soft: 1024,
                hard: 4096,
            }),
            "ExecSignal": entry(&ExecSignal { signal: 15 }),
            "ExecStarted": entry(&ExecStarted { pid: 42 }),
            "ExecStderr": entry(&ExecStderr { data: vec![1] }),
            "ExecStdin": entry(&ExecStdin { data: vec![1] }),
            "ExecStdinAck": entry(&ExecStdinAck { consumed: 16 }),
            "ExecStdinError": entry(&ExecStdinError {
                errno: Some(32),
                errno_name: Some("EPIPE".into()),
                message: "broken pipe".into(),
            }),
            "ExecStdout": entry(&ExecStdout { data: vec![1] }),
            "FsData": entry(&FsData { data: vec![1] }),
            "FsReadFileRequest": entry(&FsReadFileRequest {
                path: "/tmp/a".into(),
                max_bytes: 1024,
            }),
            "FsResponse": entry(&FsResponse {
                ok: true,
                error: Some("err".into()),
                data: Some(FsResponseData::Data(vec![1])),
            }),
            "FsWriteFileRequest": entry(&FsWriteFileRequest {
                path: "/tmp/a".into(),
                data: vec![1],
            }),
            "GuestBootstrap": entry(&bootstrap),
            "Ready": entry(&ready),
            "GuestReady": entry(&GuestReady {
                public: ready.clone(),
                applied_security_profile: Some(BootstrapSecurityProfile::Restricted),
                restore_tcp_reset_version: Some(1),
                freeze_resources_version: Some(1),
                p9_resume_version: Some(1),
                private_exec_defaults: true,
                init_observation: Some(InitObservation::Builtin),
            }),
            "GuestFrozen": entry(&GuestFrozen {
                frozen: WorkloadFrozen {
                    attempt_id: "cut".into(),
                    external_mounts_synced: true,
                    guest_bulk_bytes_target: 0,
                    input_credit: Default::default(),
                },
                frozen_resources: Some(ObservedResources {
                    query_id: [1; 16],
                    cpu: ResourceObservation::Available {
                        value: CpuReadiness {
                            possible: 4,
                            requested_online: 2,
                            actual_online: 2,
                            exact: true,
                        },
                    },
                    memory: ResourceObservation::Available {
                        value: MemoryReadiness {
                            address: 0x1000_0000,
                            region_size: 256 * 1024 * 1024,
                            requested_size: 128 * 1024 * 1024,
                            plugged_size: 128 * 1024 * 1024,
                            all_online: true,
                        },
                    },
                }),
                active_host_shares: Some(ActiveHostShareRefs {
                    observation_failed: true,
                    runtime_share_referenced: true,
                    active_mount_roots: vec!["data".into()],
                }),
            }),
            "TcpConnect": entry(&TcpConnect {
                host: "127.0.0.1".into(),
                port: 8080,
                bulk: Some(BulkOffer::tcp()),
            }),
            "TcpData": entry(&TcpData { data: vec![1] }),
            "TcpFailed": entry(&TcpFailed {
                error: "refused".into(),
            }),
        }
    });

    let mut rendered = serde_json::to_string_pretty(&payloads).expect("payload shapes serialize");
    rendered.push('\n');
    rendered
}

fn snapshot_path() -> String {
    format!(
        "{}/schema/payloads-gen-{}.json",
        env!("CARGO_MANIFEST_DIR"),
        PROTOCOL_VERSION
    )
}

fn assert_shape_is_superset(context: &str, prior: &Value, current: &Value) {
    match (prior, current) {
        (Value::Object(prior_map), Value::Object(current_map)) => {
            for (field, prior_field_shape) in prior_map {
                let current_field_shape = current_map.get(field).unwrap_or_else(|| {
                    panic!(
                        "PROTOCOL BREAK in {context}: field '{field}' was removed or renamed. \
                         Shipped protocol payload shapes are append-only; do not remove or rename fields."
                    )
                });
                assert_shape_is_superset(
                    &format!("{context}.{field}"),
                    prior_field_shape,
                    current_field_shape,
                );
            }
        }
        (Value::Array(prior_items), Value::Array(current_items)) => {
            if let (Some(p), Some(c)) = (prior_items.first(), current_items.first()) {
                assert_shape_is_superset(&format!("{context}[]"), p, c);
            }
        }
        _ => {
            assert_eq!(
                prior, current,
                "PROTOCOL BREAK in {context}: wire type changed from {prior} to {current}. \
                 Do not retype shipped protocol fields in place."
            );
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn payload_shapes_match_snapshot() {
    let rendered = render_payload_shapes();
    let path = snapshot_path();

    if std::env::var_os("UPDATE_PROTOCOL_SCHEMA").is_some() {
        let dir = format!("{}/schema", env!("CARGO_MANIFEST_DIR"));
        fs::create_dir_all(&dir).expect("create schema dir");
        fs::write(&path, &rendered).expect("write payload schema snapshot");
        return;
    }

    let existing = fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!(
            "missing protocol payload snapshot at {path}; create it with \
             `UPDATE_PROTOCOL_SCHEMA=1 cargo test -p microsandbox-protocol --test payload_schema_snapshot`"
        )
    });

    assert_eq!(
        rendered, existing,
        "PROTOCOL SHAPE ALARM: core payload shapes changed versus {path}. \
         Protocol evolution must be additive and generation-bumped, and modifying existing \
         payload structs requires explicit human approval. If approved, re-bless with \
         `UPDATE_PROTOCOL_SCHEMA=1 cargo test -p microsandbox-protocol --test payload_schema_snapshot`."
    );
}

#[test]
fn payload_shapes_are_append_only_across_generations() {
    let dir = format!("{}/schema", env!("CARGO_MANIFEST_DIR"));
    let current = serde_json::from_str::<Value>(&render_payload_shapes())
        .expect("current payload shapes are valid json");
    let current_payloads = current["payloads"].as_object().expect("payloads map");
    let current_file = format!("payloads-gen-{PROTOCOL_VERSION}.json");

    for entry in fs::read_dir(&dir).expect("read schema dir") {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        if !name.starts_with("payloads-gen-") || !name.ends_with(".json") || name == current_file {
            continue;
        }

        let content = fs::read_to_string(format!("{dir}/{name}")).unwrap();
        let prior =
            serde_json::from_str::<Value>(&content).expect("prior payload snapshot is valid json");
        let prior_payloads = prior["payloads"].as_object().expect("prior payloads map");

        for (payload_name, prior_shape) in prior_payloads {
            let current_shape = current_payloads.get(payload_name).unwrap_or_else(|| {
                panic!(
                    "PROTOCOL BREAK: payload '{payload_name}' from {name} is missing at \
                     generation {PROTOCOL_VERSION}; protocol payloads are append-only"
                )
            });
            assert_shape_is_superset(
                &format!("{name}:{payload_name}"),
                prior_shape,
                current_shape,
            );
        }
    }
}
