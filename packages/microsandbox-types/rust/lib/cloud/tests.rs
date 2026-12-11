//! Tests for the cloud wire contract.

use serde::Serialize;
use serde::de::DeserializeOwned;

use super::*;
use crate::compat;
use crate::domain::{
    DEFAULT_SANDBOX_CPUS, DEFAULT_SANDBOX_MEMORY_MIB, HostPattern, OciRootfsSource, RootDisk,
    RootfsSource, SecretSubstitution, SecretsConfig,
};
use crate::snapshot::cloud_manifest::Manifest as SnapshotManifest;

fn assert_fixture_round_trips<T>(fixture: &str)
where
    T: DeserializeOwned + Serialize,
{
    let expected: serde_json::Value = serde_json::from_str(fixture).unwrap();
    let decoded: T = serde_json::from_value(expected.clone()).unwrap();

    assert_eq!(serde_json::to_value(decoded).unwrap(), expected);
}

fn spec(name: &str) -> CloudSandboxSpec {
    CloudSandboxSpec {
        name: name.into(),
        ..Default::default()
    }
}

fn image_request(name: &str) -> CloudCreateSandboxRequest {
    CloudCreateSandboxRequest::Oci {
        sandbox: spec(name),
        reference: "python:3.12".into(),
        resources: CloudSandboxResources::default(),
        patches: Vec::new(),
        pull_policy: CloudPullPolicy::default(),
    }
}

fn restore_request(name: &str) -> CloudCreateSandboxRequest {
    CloudCreateSandboxRequest::DiskSnapshot {
        sandbox: spec(name),
        disk_snapshot_ref: CloudSnapshotLocation::Managed {
            id: "00000000-0000-0000-0000-000000000003".into(),
        },
        resources: CloudSandboxResources::default(),
        pull_policy: CloudPullPolicy::default(),
    }
}

#[test]
fn service_wire_fixtures_round_trip() {
    assert_fixture_round_trips::<CloudService>(include_str!("fixtures/service.json"));
    assert_fixture_round_trips::<CloudServiceTarget>(include_str!("fixtures/service-target.json"));
    assert_fixture_round_trips::<CloudCreateServiceRequest>(include_str!(
        "fixtures/create-service-request.json"
    ));
    assert_fixture_round_trips::<CloudUpdateServiceRequest>(include_str!(
        "fixtures/update-service-request.json"
    ));
}

#[test]
fn service_update_with_target_refuses_unknown_fields() {
    let request = include_str!("fixtures/update-service-request-unknown-with-target.json");

    assert!(serde_json::from_str::<CloudUpdateServiceRequest>(request).is_err());
}

#[test]
fn service_update_refuses_only_unknown_fields() {
    let request = include_str!("fixtures/update-service-request-unknown-only.json");

    assert!(serde_json::from_str::<CloudUpdateServiceRequest>(request).is_err());
}

#[test]
fn unknown_service_status_decodes_as_unknown() {
    let mut service: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/service.json")).unwrap();
    service["status"] = serde_json::json!("future_status");

    let service: CloudService = serde_json::from_value(service).unwrap();

    assert_eq!(service.status, CloudServiceStatus::Unknown);
}

#[test]
fn service_response_target_ignores_unknown_fields() {
    let mut service: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/service.json")).unwrap();
    service["target"]["future_option"] = serde_json::json!(true);

    let service: CloudService = serde_json::from_value(service).unwrap();

    assert_eq!(
        service.target,
        Some(CloudServiceTarget {
            sandbox: "web-1".into(),
            port: 8080,
        })
    );
}

#[test]
fn service_page_fixtures_decode_and_reencode() {
    for fixture in [
        include_str!("fixtures/service-page.json"),
        include_str!("fixtures/empty-service-page.json"),
    ] {
        let mut expected: serde_json::Value = serde_json::from_str(fixture).unwrap();
        expected.as_object_mut().unwrap().remove("has_more");
        let page: CloudPaginated<CloudService> = serde_json::from_str(fixture).unwrap();

        assert_eq!(serde_json::to_value(page).unwrap(), expected);
    }
}

#[test]
fn service_error_fixture_decodes_and_reencodes() {
    let fixture = include_str!("fixtures/service-error.json");
    let mut expected: serde_json::Value = serde_json::from_str(fixture).unwrap();
    expected["code"] = serde_json::Value::Null;
    expected["message"] = serde_json::Value::Null;
    expected["error"].as_object_mut().unwrap().remove("details");
    let error: CloudErrorBody = serde_json::from_str(fixture).unwrap();

    assert_eq!(serde_json::to_value(error).unwrap(), expected);
}

#[test]
fn create_request_serializes_flat_tagged_spec() {
    let req = image_request("agent-1");
    let json = serde_json::to_value(&req).unwrap();
    // The source is explicit while the spec remains flat (SDK parity).
    assert_eq!(json["source"], "oci");
    assert_eq!(json["name"], "agent-1");
    assert_eq!(json["reference"], "python:3.12");
    assert!(json.get("image").is_none());
    assert!(json.get("deployment_profile").is_none());

    let back: CloudCreateSandboxRequest = serde_json::from_value(json).unwrap();
    assert_eq!(back.sandbox_spec().name, "agent-1");
}

#[test]
fn cloud_network_ignores_unsupported_options() {
    let network: CloudNetworkSpec = serde_json::from_value(serde_json::json!({
        "enabled": false,
        "max_connections": 64,
        "max_udp_connections": 32,
        "rate_limiter": {
            "egress": {
                "bandwidth": {"size": 1024, "refill_time_ms": 1000}
            }
        }
    }))
    .unwrap();

    assert!(!network.enabled);
    assert_eq!(network.max_tcp_connections, Some(64));
    assert_eq!(network.max_udp_connections, Some(32));
    assert!(
        serde_json::to_value(network)
            .unwrap()
            .get("rate_limiter")
            .is_none()
    );
}

#[test]
fn create_request_ignores_future_fields_at_nested_boundaries() {
    let baseline = serde_json::json!({
        "source": "oci",
        "name": "agent-1",
        "reference": "alpine",
        "resources": {"vcpus": 2},
        "network": {
            "enabled": false,
            "max_connections": 64,
            "secrets": {"entries": [], "violation_action": {"type": "block"}}
        },
        "runtime": {"workdir": "/app"},
        "mounts": [{"type": "tmpfs", "guest": "/tmp", "options": {}}],
        "patches": [{"type": "text", "path": "/hello", "content": "world", "replace": false}],
        "rlimits": [{"resource": "nofile", "soft": 64, "hard": 128}],
        "lifecycle": {}
    });
    let expected: CloudCreateSandboxRequest = serde_json::from_value(baseline.clone()).unwrap();
    let expected = serde_json::to_value(expected).unwrap();
    for pointer in [
        "",
        "/resources",
        "/network",
        "/network/secrets",
        "/network/secrets/violation_action",
        "/runtime",
        "/mounts/0",
        "/mounts/0/options",
        "/patches/0",
        "/rlimits/0",
        "/lifecycle",
    ] {
        let mut future = baseline.clone();
        future
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                "future_option".into(),
                serde_json::json!({"nested": [true, null, "future"]}),
            );
        let request: CloudCreateSandboxRequest = serde_json::from_value(future)
            .unwrap_or_else(|error| panic!("future field at {pointer}: {error}"));
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            expected,
            "{pointer}"
        );
    }
}

#[test]
fn create_request_defaults_fields_missing_from_older_clients() {
    let request: CloudCreateSandboxRequest = serde_json::from_value(serde_json::json!({
        "source": "oci",
        "name": "older-client",
        "reference": "alpine",
        "network": {"enabled": true}
    }))
    .unwrap();

    assert!(request.sandbox_spec().network.enabled);
    assert!(request.sandbox_spec().network.strict);
    assert_eq!(request.sandbox_spec().network.max_tcp_connections, None);
    assert_eq!(request.sandbox_spec().runtime.workdir, None);
}

#[test]
fn create_request_still_validates_known_fields_and_variants() {
    for invalid in [
        serde_json::json!({"source": "oci", "reference": "alpine", "network": {"enabled": "yes"}}),
        serde_json::json!({"source": "oci", "reference": "alpine", "network": {"strict": "yes"}}),
        serde_json::json!({"source": "oci", "reference": "alpine", "network": {"max_connections": -1}}),
        serde_json::json!({"source": "oci", "reference": "alpine", "runtime": {"workdir": 42}}),
        serde_json::json!({"source": "oci", "reference": "alpine", "resources": {"vcpus": 256}}),
        serde_json::json!({"source": "oci"}),
        serde_json::json!({"source": "future_source", "reference": "alpine"}),
        serde_json::json!({"source": "oci", "reference": "alpine", "pull_policy": "future_policy"}),
        serde_json::json!({"source": "oci", "reference": "alpine", "rlimits": [{"resource": "nofile", "soft": 64}]}),
        serde_json::json!({"image": {"type": "oci"}}),
        serde_json::json!({"image": {"type": "future_source"}}),
    ] {
        assert!(
            serde_json::from_value::<CloudCreateSandboxRequest>(invalid.clone()).is_err(),
            "invalid known configuration was accepted: {invalid}"
        );
    }
}

#[test]
fn cloud_rootfs_source_uses_internal_tagging() {
    let json = serde_json::to_value(CloudRootfsSource::Oci {
        reference: "python:3.12".into(),
    })
    .unwrap();
    assert_eq!(
        json,
        serde_json::json!({"type": "oci", "reference": "python:3.12"})
    );

    let bind = serde_json::to_value(CloudRootfsSource::Bind {
        path: "/host".into(),
    })
    .unwrap();
    assert_eq!(bind, serde_json::json!({"type": "bind", "path": "/host"}));

    let back: CloudRootfsSource = serde_json::from_value(json).unwrap();
    assert!(matches!(back, CloudRootfsSource::Oci { reference } if reference == "python:3.12"));
}

#[test]
fn cloud_secret_twins_use_internal_tagging() {
    // Scalar domain variants normalize to a uniform `{ "type", value }` union.
    assert_eq!(
        serde_json::to_value(CloudHostPattern::Exact {
            value: "api.example.com".into(),
        })
        .unwrap(),
        serde_json::json!({"type": "exact", "value": "api.example.com"})
    );
    assert_eq!(
        serde_json::to_value(CloudSecretSource::Env {
            var: "OPENAI".into()
        })
        .unwrap(),
        serde_json::json!({"type": "env", "var": "OPENAI"})
    );
    assert_eq!(
        serde_json::to_value(CloudViolationAction::BlockAndLog).unwrap(),
        serde_json::json!({"type": "block_and_log"})
    );
}

#[test]
fn cloud_secrets_config_round_trips_through_domain() {
    let cloud = CloudSecretsConfig {
        entries: vec![CloudSecretEntry {
            env_var: "OPENAI_API_KEY".into(),
            value: "sk-x".into(),
            source: Some(CloudSecretSource::Env {
                var: "OPENAI".into(),
            }),
            placeholder: "$MSB_OPENAI".into(),
            allowed_hosts: vec![CloudHostPattern::Exact {
                value: "api.openai.com".into(),
            }],
            passthrough_hosts: vec![CloudHostPattern::Exact {
                value: "api.anthropic.com".into(),
            }],
            substitution: SecretSubstitution::default(),
            violation_action: Some(CloudViolationAction::BlockAndTerminate),
            require_tls_identity: true,
        }],
        passthrough_hosts: Some(vec![CloudHostPattern::Any]),
        violation_action: CloudViolationAction::BlockAndLog,
    };

    let wire = serde_json::to_value(&cloud).unwrap();
    let decoded: CloudSecretsConfig = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), wire);
    let back: CloudSecretsConfig = SecretsConfig::from(cloud.clone()).into();
    assert_eq!(back.entries.len(), 1);
    assert_eq!(back.entries[0].value, "sk-x");
    assert_eq!(back.entries[0].allowed_hosts.len(), 1);
    assert_eq!(back.entries[0].passthrough_hosts.len(), 1);
    assert!(matches!(
        back.entries[0].violation_action,
        Some(CloudViolationAction::BlockAndTerminate)
    ));
}

#[test]
fn cloud_create_request_debug_redacts_secret_values() {
    const MATERIAL: &str = "distinctive-cloud-secret-material";

    let mut request = image_request("agent-1");
    let CloudCreateSandboxRequest::Oci { sandbox, .. } = &mut request else {
        panic!("expected OCI create request");
    };
    let entry = CloudSecretEntry {
        env_var: "API_KEY".into(),
        value: MATERIAL.into(),
        source: None,
        placeholder: "$MSB_API_KEY".into(),
        allowed_hosts: vec![CloudHostPattern::Exact {
            value: "api.example.com".into(),
        }],
        substitution: SecretSubstitution::default(),
        passthrough_hosts: Vec::new(),
        violation_action: None,
        require_tls_identity: true,
    };
    let serialized = serde_json::to_value(&entry).unwrap();
    sandbox.network.secrets = Some(CloudSecretsConfig {
        entries: vec![entry],
        ..Default::default()
    });

    for rendered in [format!("{request:?}"), format!("{request:#?}")] {
        assert!(!rendered.contains(MATERIAL), "value leaked: {rendered}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        assert!(rendered.contains("API_KEY"), "{rendered}");
    }
    assert_eq!(serialized["value"], MATERIAL);
}

#[test]
fn create_request_converts_disk_size_to_oci_rootfs() {
    let mut req = image_request("agent-1");
    assert!(req.set_oci_disk_size_mib(8192));

    let domain = SandboxSpec::try_from(req).unwrap();

    assert_eq!(domain.resources.cpus, DEFAULT_SANDBOX_CPUS);
    assert_eq!(domain.resources.memory_mib, DEFAULT_SANDBOX_MEMORY_MIB);
    assert_eq!(domain.resources.thp, TransparentHugePagePolicy::Madvise);
    match domain.image {
        RootfsSource::Oci(oci) => {
            assert_eq!(oci.reference, "python:3.12");
            assert_eq!(oci.root_disk, Some(RootDisk::managed(8192)));
        }
        other => panic!("expected OCI rootfs, got {other:?}"),
    }
}

#[test]
fn cloud_resources_do_not_carry_host_runtime_policy() {
    let mut domain = SandboxSpec::try_from(image_request("agent-1")).unwrap();
    domain.resources.cpu_placement = CpuPlacement::Spread;
    domain.resources.placement_profile = Some("locality".into());
    domain.resources.thp = TransparentHugePagePolicy::Always;

    let cloud = CloudCreateSandboxRequest::from(domain);
    let wire = serde_json::to_value(&cloud).unwrap();
    let resources = &wire["resources"];
    assert!(resources.get("cpu_placement").is_none());
    assert!(resources.get("placement_profile").is_none());
    assert!(resources.get("thp").is_none());

    let round_trip = SandboxSpec::try_from(cloud).unwrap();
    assert_eq!(round_trip.resources.cpu_placement, CpuPlacement::Inherit);
    assert!(round_trip.resources.placement_profile.is_none());
    assert_eq!(round_trip.resources.thp, TransparentHugePagePolicy::Madvise);
}

#[test]
fn legacy_request_rejects_disk_size_for_non_oci_rootfs() {
    let request = serde_json::from_value::<CloudCreateSandboxRequest>(serde_json::json!({
        "name": "agent-1",
        "image": {"type": "bind", "path": "/tmp/rootfs"},
        "resources": {
            "vcpus": 1,
            "memory_mib": 512,
            "disk_size_mib": 8192,
        },
    }));

    assert!(request.unwrap_err().to_string().contains("disk_size_mib"));
}

#[test]
fn domain_spec_converts_oci_size_to_cloud_resources() {
    let domain = SandboxSpec {
        name: "agent-1".into(),
        image: RootfsSource::Oci(OciRootfsSource {
            reference: "python:3.12".into(),
            root_disk: Some(RootDisk::managed(8192)),
        }),
        deployment_profile: DeploymentProfile::MultiTenant,
        ..Default::default()
    };

    let req = CloudCreateSandboxRequest::from(domain);

    // The hosting platform, not a tenant create request, selects the
    // effective deployment profile.
    assert!(
        serde_json::to_value(&req)
            .unwrap()
            .get("deployment_profile")
            .is_none()
    );

    assert_eq!(req.oci_disk_size_mib(), Some(Some(8192)));
    assert_eq!(req.oci_reference(), Some("python:3.12"));
}

#[test]
fn create_request_minimal_defaults() {
    // Only the spec's name + image are set; everything else defaults.
    let req = image_request("agent-1");
    let json = serde_json::to_value(&req).unwrap();
    let back: CloudCreateSandboxRequest = serde_json::from_value(json).unwrap();
    assert_eq!(back.sandbox_spec().name, "agent-1");
}

#[test]
fn sandbox_response_accepts_curated_optional_spec() {
    let sb = CloudCreateSandboxResponse {
        id: "00000000-0000-0000-0000-000000000002".into(),
        org_id: "00000000-0000-0000-0000-000000000001".into(),
        name: "agent-1".into(),
        slug: "brave-otter".into(),
        status: CloudSandboxStatus::Created,
        status_reason: None,
        spec: Some(serde_json::json!({
            "image": "python:3.12",
            "resources": { "vcpus": 2, "memory_mib": 1024 },
        })),
        ephemeral: true,
        created_at: "2026-05-17T12:00:00Z".parse().unwrap(),
        started_at: None,
        stopped_at: None,
        last_failure_message: None,
    };
    let json = serde_json::to_value(&sb).unwrap();
    assert_eq!(json["slug"], "brave-otter");
    assert_eq!(json["name"], "agent-1");

    let back: CloudCreateSandboxResponse = serde_json::from_value(json).unwrap();
    assert_eq!(back.slug, "brave-otter");
    assert_eq!(back.status, CloudSandboxStatus::Created);
    assert_eq!(back.spec.as_ref().unwrap()["image"], "python:3.12");
    assert!(back.started_at.is_none());
}

#[test]
fn sandbox_response_accepts_omitted_spec() {
    let json = serde_json::json!({
        "id": "00000000-0000-0000-0000-000000000002",
        "org_id": "00000000-0000-0000-0000-000000000001",
        "name": "agent-1",
        "slug": "brave-otter",
        "status": "running",
        "ephemeral": false,
        "created_at": "2026-05-17T12:00:00Z",
        "started_at": "2026-05-17T12:00:01Z",
        "stopped_at": null,
        "last_failure_message": null
    });

    let response: CloudCreateSandboxResponse = serde_json::from_value(json).unwrap();

    assert!(response.spec.is_none());
    assert_eq!(response.status, CloudSandboxStatus::Running);
}

#[test]
fn sandbox_response_decodes_new_and_unknown_statuses() {
    let mut body = serde_json::json!({
        "id": "00000000-0000-0000-0000-000000000002",
        "org_id": "00000000-0000-0000-0000-000000000001",
        "name": "agent-1",
        "slug": "brave-otter",
        "status": "running",
        "status_reason": null,
        "spec": null,
        "ephemeral": false,
        "created_at": "2026-05-17T12:00:00Z",
        "started_at": "2026-05-17T12:00:01Z",
        "stopped_at": null,
        "last_failure_message": null
    });

    for (wire_status, expected) in [
        ("saving_state", CloudSandboxStatus::SavingState),
        (
            "temporarily_unavailable",
            CloudSandboxStatus::TemporarilyUnavailable,
        ),
        (
            "recovery_decision_required",
            CloudSandboxStatus::RecoveryDecisionRequired,
        ),
        ("not_a_real_status", CloudSandboxStatus::Unknown),
    ] {
        body["status"] = serde_json::json!(wire_status);

        let response: CloudCreateSandboxResponse = serde_json::from_value(body.clone()).unwrap();

        assert_eq!(response.status, expected);
    }

    assert_eq!(
        serde_json::to_value(CloudSandboxStatus::Unknown).unwrap(),
        serde_json::json!("unknown")
    );
}

#[test]
fn snapshot_location_uses_internal_tagging() {
    assert_eq!(
        serde_json::to_value(CloudSnapshotLocation::Managed {
            id: "snap-00000000-0000-0000-0000-000000000003".into(),
        })
        .unwrap(),
        serde_json::json!({
            "type": "managed",
            "id": "snap-00000000-0000-0000-0000-000000000003",
        })
    );
    assert_eq!(
        serde_json::to_value(CloudSnapshotLocation::HostVolume {
            path: "/mnt/snapshots/post-setup".into(),
        })
        .unwrap(),
        serde_json::json!({"type": "host_volume", "path": "/mnt/snapshots/post-setup"})
    );
}

#[test]
fn create_request_requires_exactly_one_rootfs_origin() {
    let neither = serde_json::from_value::<CloudCreateSandboxRequest>(serde_json::json!({
        "name": "agent-1",
    }));
    assert!(neither.is_err());

    let both = serde_json::from_value::<CloudCreateSandboxRequest>(serde_json::json!({
        "name": "agent-1",
        "image": {"type": "oci", "reference": "python:3.12"},
        "disk_snapshot_ref": {
            "type": "managed",
            "id": "00000000-0000-0000-0000-000000000003",
        },
    }));
    assert!(both.is_err());
}

#[test]
fn create_request_deserializes_managed_snapshot_restore() {
    let req: CloudCreateSandboxRequest = serde_json::from_value(serde_json::json!({
        "source": "disk_snapshot",
        "name": "agent-1",
        "disk_snapshot_ref": {
            "type": "managed",
            "id": "00000000-0000-0000-0000-000000000003",
        },
    }))
    .unwrap();

    assert_eq!(
        req.disk_snapshot_ref(),
        Some(&CloudSnapshotLocation::Managed {
            id: "00000000-0000-0000-0000-000000000003".into(),
        })
    );
}

#[test]
fn create_request_accepts_legacy_untagged_sources() {
    let image: CloudCreateSandboxRequest = serde_json::from_value(serde_json::json!({
        "name": "image",
        "image": {"type": "oci", "reference": "python:3.12"},
    }))
    .unwrap();
    assert!(matches!(image, CloudCreateSandboxRequest::Oci { .. }));

    let restore: CloudCreateSandboxRequest = serde_json::from_value(serde_json::json!({
        "name": "restore",
        "disk_snapshot_ref": {
            "type": "managed",
            "id": "00000000-0000-0000-0000-000000000003",
        },
    }))
    .unwrap();
    assert!(matches!(
        restore,
        CloudCreateSandboxRequest::DiskSnapshot { .. }
    ));
}

#[test]
fn create_request_rejects_invalid_tagged_sources() {
    for body in [
        serde_json::json!({
            "source": "image",
            "name": "missing-image",
        }),
        serde_json::json!({
            "source": "disk_snapshot",
            "name": "wrong-field",
            "image": {"type": "oci", "reference": "python:3.12"},
        }),
        serde_json::json!({
            "source": "future_source",
            "name": "unknown",
            "image": {"type": "oci", "reference": "python:3.12"},
        }),
    ] {
        assert!(serde_json::from_value::<CloudCreateSandboxRequest>(body).is_err());
    }
}

#[test]
fn create_request_wire_body_with_image_and_snapshot_fails_validation() {
    let req = serde_json::from_value::<CloudCreateSandboxRequest>(serde_json::json!({
        "name": "agent-1",
        "image": {"type": "oci", "reference": "python:3.12"},
        "disk_snapshot_ref": {
            "type": "managed",
            "id": "00000000-0000-0000-0000-000000000003",
        },
    }));

    assert!(req.is_err());
}

#[test]
fn create_request_accepts_disk_size_for_snapshot_restore() {
    let restore = serde_json::from_value::<CloudCreateSandboxRequest>(serde_json::json!({
        "name": "agent-1",
        "disk_snapshot_ref": {
            "type": "managed",
            "id": "00000000-0000-0000-0000-000000000003",
        },
        "resources": {
            "vcpus": 2,
            "memory_mib": 1024,
            "disk_size_mib": 8192,
        },
    }))
    .unwrap();

    assert_eq!(restore.snapshot_disk_size_mib(), Some(Some(8192)));
    let serialized = serde_json::to_value(&restore).unwrap();
    assert_eq!(serialized["resources"]["disk_size_mib"], 8192);
}

#[test]
fn unresolved_snapshot_reference_conversion_errors() {
    let err = SandboxSpec::try_from(restore_request("agent-1")).unwrap_err();

    assert!(err.to_string().contains("disk_snapshot_ref"));
}

#[test]
fn domain_spec_converts_to_oci_without_snapshot() {
    let cloud = CloudCreateSandboxRequest::from(SandboxSpec {
        name: "agent-1".into(),
        ..Default::default()
    });

    assert!(matches!(cloud, CloudCreateSandboxRequest::Oci { .. }));
    let json = serde_json::to_value(&cloud).unwrap();
    assert_eq!(json["source"], "oci");
    assert!(json.get("image").is_none());
    assert!(json.get("disk_snapshot_ref").is_none());
}

fn sample_snapshot_manifest() -> SnapshotManifest {
    use crate::snapshot::cloud_manifest::{
        FileSnapshotState, ImageRef, SCHEMA_VERSION, SNAPSHOT_ARTIFACT_KIND, SnapshotFormat,
        SnapshotScope, SnapshotState, UpperIntegrity, UpperLayer,
    };

    SnapshotManifest {
        schema: SCHEMA_VERSION,
        artifact: SNAPSHOT_ARTIFACT_KIND.into(),
        scope: SnapshotScope::Disk,
        created_at: "2026-05-01T12:00:00Z".into(),
        parent: None,
        image: ImageRef {
            reference: "docker.io/library/python:3.12".into(),
            manifest_digest:
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        },
        source_sandbox: Some("agent-1".into()),
        state: SnapshotState::File(FileSnapshotState {
            format: SnapshotFormat::Raw,
            fstype: "ext4".into(),
            upper: UpperLayer {
                file: "upper.ext4".into(),
                size_bytes: 4_294_967_296,
                integrity: Some(UpperIntegrity::SparseSha256V1 {
                    digest:
                        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            .into(),
                }),
            },
        }),
        labels: BTreeMap::new(),
        extensions: BTreeMap::new(),
        requires: Vec::new(),
    }
}

#[test]
fn cloud_snapshot_serializes_approved_shape_and_round_trips() {
    let manifest = sample_snapshot_manifest();
    let digest = manifest.digest().unwrap();
    let snapshot = CloudSnapshot::Disk {
        snapshot: CloudSnapshotDetails {
            name: "post-setup".into(),
            location: CloudSnapshotLocation::Managed {
                id: "snap-00000000-0000-0000-0000-000000000003".into(),
            },
            sandbox_id: Some("00000000-0000-0000-0000-000000000002".into()),
            group: None,
            digest: digest.clone(),
            size_bytes: 4_294_967_296,
            manifest,
            labels: BTreeMap::from([("owner".into(), "alice".into())]),
            created_at: "2026-05-17T12:00:00Z".parse().unwrap(),
        },
    };

    let json = serde_json::to_value(&snapshot).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "kind": "disk",
            "name": "post-setup",
            "location": {
                "type": "managed",
                "id": "snap-00000000-0000-0000-0000-000000000003",
            },
            "sandbox_id": "00000000-0000-0000-0000-000000000002",
            "digest": digest,
            "size_bytes": 4_294_967_296_u64,
            "manifest": {
                "schema": 1,
                "artifact": "snapshot",
                "scope": "disk",
                "created_at": "2026-05-01T12:00:00Z",
                "parent": null,
                "image": {
                    "ref": "docker.io/library/python:3.12",
                    "manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                },
                "source_sandbox": "agent-1",
                "state": {
                    "kind": "file",
                    "format": "raw",
                    "fstype": "ext4",
                    "upper": {
                        "file": "upper.ext4",
                        "size_bytes": 4_294_967_296_u64,
                        "integrity": {
                            "algorithm": "msb-sparse-sha256-v1",
                            "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        },
                    },
                },
                "labels": {},
                "extensions": {},
                "requires": [],
            },
            "labels": {"owner": "alice"},
            "created_at": "2026-05-17T12:00:00Z",
        })
    );

    let back: CloudSnapshot = serde_json::from_value(json).unwrap();
    assert_eq!(back.kind(), CloudSnapshotKind::Disk);
    assert_eq!(back.details().digest, snapshot.details().digest);
    assert_eq!(back.details().manifest, snapshot.details().manifest);
    assert_eq!(back.details().location, snapshot.details().location);
}

#[test]
fn snapshot_operation_serializes_approved_shape() {
    let operation = CloudSnapshotOperation {
        id: "op-00000000-0000-0000-0000-000000000004".into(),
        kind: CloudSnapshotKind::Disk,
        status: CloudSnapshotOperationStatus::Failed,
        result: None,
        head_update: None,
        error: Some(CloudErrorDetails {
            code: Some("snapshot_failed".into()),
            message: Some("sandbox stopped during capture".into()),
        }),
        created_at: "2026-05-17T12:00:00Z".parse().unwrap(),
        updated_at: "2026-05-17T12:00:05Z".parse().unwrap(),
        completed_at: Some("2026-05-17T12:00:05Z".parse().unwrap()),
    };

    let json = serde_json::to_value(&operation).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "id": "op-00000000-0000-0000-0000-000000000004",
            "kind": "disk",
            "status": "failed",
            "result": null,
            "error": {
                "code": "snapshot_failed",
                "message": "sandbox stopped during capture",
            },
            "created_at": "2026-05-17T12:00:00Z",
            "updated_at": "2026-05-17T12:00:05Z",
            "completed_at": "2026-05-17T12:00:05Z",
        })
    );

    let back: CloudSnapshotOperation = serde_json::from_value(json).unwrap();
    assert_eq!(back.status, CloudSnapshotOperationStatus::Failed);
    assert!(back.result.is_none());
    assert_eq!(back.error.unwrap().code.as_deref(), Some("snapshot_failed"));
    assert!(back.completed_at.is_some());
}

#[test]
fn snapshot_operation_status_serializes_snake_case() {
    use CloudSnapshotOperationStatus::*;

    for (status, expected) in [
        (Queued, "queued"),
        (InProgress, "in_progress"),
        (Succeeded, "succeeded"),
        (Failed, "failed"),
    ] {
        assert_eq!(
            serde_json::to_value(status).unwrap(),
            serde_json::json!(expected)
        );
    }
}

#[test]
fn in_flight_snapshot_operation_defaults_result_fields() {
    let operation: CloudSnapshotOperation = serde_json::from_value(serde_json::json!({
        "id": "op-00000000-0000-0000-0000-000000000004",
        "kind": "disk",
        "status": "in_progress",
        "created_at": "2026-05-17T12:00:00Z",
        "updated_at": "2026-05-17T12:00:01Z",
    }))
    .unwrap();

    assert_eq!(operation.kind, CloudSnapshotKind::Disk);
    assert_eq!(operation.status, CloudSnapshotOperationStatus::InProgress);
    assert!(operation.result.is_none());
    assert!(operation.error.is_none());
    assert!(operation.completed_at.is_none());
}

#[test]
fn create_snapshot_request_serializes_approved_shape() {
    let request = CloudCreateSnapshotRequest::Disk {
        snapshot: CloudSnapshotSpec {
            sandbox_id: Some("00000000-0000-0000-0000-000000000002".into()),
            name: "post-setup".into(),
            group: None,
            dest_dir: Some("/mnt/snapshots".into()),
            labels: BTreeMap::from([("owner".into(), "alice".into())]),
            force: true,
            record_integrity: true,
        },
    };

    assert_eq!(
        serde_json::to_value(&request).unwrap(),
        serde_json::json!({
            "kind": "disk",
            "sandbox_id": "00000000-0000-0000-0000-000000000002",
            "name": "post-setup",
            "dest_dir": "/mnt/snapshots",
            "labels": {"owner": "alice"},
            "force": true,
            "record_integrity": true,
        })
    );
}

#[test]
fn create_snapshot_request_requires_sandbox_and_name_and_defaults_the_rest() {
    let request: CloudCreateSnapshotRequest = serde_json::from_value(serde_json::json!({
        "kind": "disk",
        "sandbox_id": "00000000-0000-0000-0000-000000000002",
        "name": "post-setup",
    }))
    .unwrap();

    assert_eq!(request.kind(), CloudSnapshotKind::Disk);
    let request = request.snapshot_spec();
    assert_eq!(
        request.sandbox_id.as_deref(),
        Some("00000000-0000-0000-0000-000000000002")
    );
    assert_eq!(request.name, "post-setup");
    assert!(request.dest_dir.is_none());
    assert!(request.labels.is_empty());
    assert!(!request.force);
    assert!(!request.record_integrity);

    // Defaulted fields stay off the wire entirely.
    assert_eq!(
        serde_json::to_value(CloudCreateSnapshotRequest::Disk {
            snapshot: request.clone(),
        })
        .unwrap(),
        serde_json::json!({
            "kind": "disk",
            "sandbox_id": "00000000-0000-0000-0000-000000000002",
            "name": "post-setup",
        })
    );

    let omitted_sandbox = serde_json::from_value::<CloudCreateSnapshotRequest>(serde_json::json!({
        "kind": "disk",
        "name": "post-setup",
        "group": { "mode": "append", "group_id": "00000000-0000-0000-0000-000000000020" },
    }))
    .unwrap();
    assert!(omitted_sandbox.snapshot_spec().sandbox_id.is_none());
    assert!(
        serde_json::from_value::<CloudCreateSnapshotRequest>(serde_json::json!({
            "kind": "disk",
            "name": "post-setup",
            "group": { "mode": "append", "name": "app" },
        }))
        .is_err()
    );

    let omitted_name = serde_json::from_value::<CloudCreateSnapshotRequest>(serde_json::json!({
        "kind": "disk",
        "sandbox_id": "00000000-0000-0000-0000-000000000002",
        "group": { "name": "app", "mode": "create" },
    }))
    .unwrap();
    assert!(omitted_name.snapshot_spec().name.is_empty());

    let missing_kind = serde_json::from_value::<CloudCreateSnapshotRequest>(serde_json::json!({
        "sandbox_id": "00000000-0000-0000-0000-000000000002",
        "name": "post-setup",
    }));
    assert!(missing_kind.is_err());

    let unsupported_kind =
        serde_json::from_value::<CloudCreateSnapshotRequest>(serde_json::json!({
            "kind": "checkpoint",
            "sandbox_id": "00000000-0000-0000-0000-000000000002",
            "name": "post-setup",
        }));
    assert!(unsupported_kind.is_err());

    let legacy_source = serde_json::from_value::<CloudCreateSnapshotRequest>(serde_json::json!({
        "kind": "disk",
        "source_sandbox": "00000000-0000-0000-0000-000000000002",
        "name": "post-setup",
    }))
    .unwrap();
    assert!(legacy_source.snapshot_spec().sandbox_id.is_none());
}

#[test]
fn tcp_aliases_preserve_the_existing_cloud_wire_key() {
    for name in ["max_connections", "max_tcp_connections"] {
        let network: CloudNetworkSpec = serde_json::from_value(serde_json::json!({
            name: 64, "max_udp_connections": 8
        }))
        .unwrap();
        let wire = serde_json::to_value(network).unwrap();
        assert_eq!(wire["max_connections"], 64);
        assert_eq!(wire["max_udp_connections"], 8);
        assert!(wire.get("max_tcp_connections").is_none());
    }
    assert!(
        serde_json::from_value::<CloudNetworkSpec>(serde_json::json!({
            "max_connections": 64, "max_tcp_connections": 64
        }))
        .is_err()
    );
}

#[test]
fn previous_version_cloud_secrets_translate_to_current_wire() {
    for headers in [false, true] {
        for basic_auth in [false, true] {
            let value = serde_json::json!({
                "on_violation":{"type":"passthrough","hosts":[{"type":"exact","value":"global.example"}]},
                "entries":[{
                    "env_var":"KEY","value":"synthetic","placeholder":"$KEY",
                    "allowed_hosts":[{"type":"exact","value":"allowed.example"}],
                    "injection":{"headers":headers,"basic_auth":basic_auth,"query_params":true,"body":false},
                    "on_violation":{"type":"passthrough","hosts":[{"type":"exact","value":"entry.example"}]}
                }]
            });
            let cloud: CloudSecretsConfig = serde_json::from_value(value).unwrap();
            let wire = serde_json::to_value(&cloud).unwrap();
            assert_eq!(
                wire["entries"][0]["substitution"]["headers"],
                headers || basic_auth
            );
            assert_eq!(wire["entries"][0]["substitution"]["query"], true);
            assert!(!wire.to_string().contains("unknown_future_scope"));
            assert!(wire.get("on_violation").is_none());
            let domain = SecretsConfig::from(cloud);
            assert_eq!(
                domain.passthrough_hosts,
                Some(vec![HostPattern::Exact("global.example".into())])
            );
            assert_eq!(
                domain.secrets[0].passthrough_hosts,
                vec![HostPattern::Exact("entry.example".into())]
            );
        }
    }
}

#[test]
fn cloud_current_scopes_ignore_unknown_fields_and_preserve_block_override() {
    let cloud: CloudSecretsConfig = serde_json::from_value(serde_json::json!({
        "on_violation":{"type":"passthrough","hosts":[{"type":"any"}]},
        "entries":[{"env_var":"KEY","placeholder":"$KEY", "allowed_hosts":[{"type":"any"}],
            "substitution":{"headers":false,"query":true,"body":false,"unknown_future_scope":true},
            "violation_action":{"type":"block"}}]
    }))
    .unwrap();
    let entry = &cloud.entries[0];
    assert!(!entry.substitution.headers);
    assert!(entry.passthrough_hosts.is_empty());
    let wire = serde_json::to_value(cloud).unwrap();
    assert_eq!(wire["entries"][0]["violation_action"]["type"], "block");
}

#[test]
fn cloud_conflicting_old_and_new_fields_are_rejected() {
    for value in [
        serde_json::json!({"on_violation":{"type":"block"}, "violation_action":{"type":"block"}}),
        serde_json::json!({"entries":[{"env_var":"KEY","placeholder":"$KEY", "injection":{},"substitution":{}}]}),
    ] {
        assert!(serde_json::from_value::<CloudSecretsConfig>(value).is_err());
    }
}

#[test]
fn cloud_global_passthrough_survives_roundtrip_and_later_secret_additions() {
    for value in [
        serde_json::json!({"on_violation":{"type":"passthrough","hosts":[{"type":"exact","value":"global.example"}]}}),
        serde_json::json!({"passthrough_hosts":[{"type":"exact","value":"global.example"}]}),
    ] {
        let cloud: CloudSecretsConfig = serde_json::from_value(value).unwrap();
        let wire = serde_json::to_value(cloud).unwrap();
        assert_eq!(wire["passthrough_hosts"][0]["value"], "global.example");
        let mut cloud: CloudSecretsConfig = serde_json::from_value(wire).unwrap();
        for action in [None, Some(serde_json::json!({"type":"block"}))] {
            cloud.entries.push(
                serde_json::from_value(serde_json::json!({
                    "env_var":"KEY", "placeholder":"$KEY", "violation_action":action
                }))
                .unwrap(),
            );
        }
        let domain = SecretsConfig::from(cloud);
        let launch = compat::v0_7_0::local::secrets::to_previous_version(&domain);
        assert_eq!(
            launch.secrets[0].passthrough_hosts,
            vec![HostPattern::Exact("global.example".into())]
        );
        assert!(launch.secrets[1].passthrough_hosts.is_empty());
        assert!(domain.secrets[0].passthrough_hosts.is_empty());
        assert!(domain.passthrough_hosts.is_some());
    }
}

#[test]
fn cloud_global_passthrough_preserves_absent_and_empty_defaults() {
    for value in [
        serde_json::json!({}),
        serde_json::json!({"passthrough_hosts":[]}),
    ] {
        let cloud: CloudSecretsConfig = serde_json::from_value(value.clone()).unwrap();
        let back: CloudSecretsConfig = SecretsConfig::from(cloud).into();
        let wire = serde_json::to_value(back).unwrap();
        assert_eq!(
            wire.get("passthrough_hosts"),
            value.get("passthrough_hosts")
        );
    }
}

#[test]
fn cloud_previous_version_injection_defaults_and_current_scopes_stay_distinct() {
    for (scope, expected_headers) in [
        (serde_json::json!({"injection":{"headers":false}}), true),
        (serde_json::json!({"substitution":{"headers":false}}), false),
        (serde_json::json!({}), true),
    ] {
        let mut value = serde_json::json!({"env_var":"KEY", "placeholder":"$KEY"});
        value
            .as_object_mut()
            .unwrap()
            .extend(scope.as_object().unwrap().clone());
        let entry: CloudSecretEntry = serde_json::from_value(value).unwrap();
        assert_eq!(entry.substitution.headers, expected_headers);
        assert!(!entry.substitution.query);
        assert!(!entry.substitution.body);
        assert!(entry.require_tls_identity);
    }
}

#[test]
fn cloud_compatibility_rejects_conflicts_and_malformed_values_without_echoing_secrets() {
    for policy in [
        serde_json::json!({"injection":null}),
        serde_json::json!({"substitution":null}),
        serde_json::json!({"injection":{},"substitution":{}}),
        serde_json::json!({"injection":{"query_params":false,"query":true}}),
        serde_json::json!({"injection":{"basic_auth":"private-token"}}),
        serde_json::json!({"passthrough_hosts":null}),
        serde_json::json!({"on_violation":null,"violation_action":null}),
        serde_json::json!({"on_violation":{"type":"passthrough","hosts":[]},"passthrough_hosts":[]}),
        serde_json::json!({"source":{"type":"private-token"}}),
    ] {
        let mut entry =
            serde_json::json!({"env_var":"KEY","placeholder":"$KEY","value":"private-token"});
        entry
            .as_object_mut()
            .unwrap()
            .extend(policy.as_object().unwrap().clone());
        let error = serde_json::from_value::<CloudSecretEntry>(entry).unwrap_err();
        assert!(!error.to_string().contains("private-token"));
    }
    for value in [
        serde_json::json!({"violation_action":null}),
        serde_json::json!({"on_violation":null}),
        serde_json::json!({"on_violation":{"type":"passthrough","hosts":[]},"passthrough_hosts":null}),
    ] {
        assert!(serde_json::from_value::<CloudSecretsConfig>(value).is_err());
    }
    let entry: CloudSecretEntry = serde_json::from_value(serde_json::json!({
        "env_var":"KEY","placeholder":"$KEY","violation_action":null
    }))
    .unwrap();
    assert!(entry.violation_action.is_none());
}

#[test]
fn cloud_compatibility_rejects_duplicate_json_keys_without_echoing_secrets() {
    for raw in [
        r#"{"env_var":"KEY","env_var":"private-token","placeholder":"$KEY"}"#,
        r#"{"env_var":"KEY","placeholder":"$KEY","injection":{"basic_auth":true,"basic_auth":false}}"#,
        r#"{"env_var":"KEY","placeholder":"$KEY","on_violation":{"type":"block","type":"passthrough","hosts":[]}}"#,
    ] {
        let error = serde_json::from_str::<CloudSecretEntry>(raw).unwrap_err();
        assert!(!error.to_string().contains("private-token"));
        let config = format!(r#"{{"entries":[{raw}]}}"#);
        assert!(serde_json::from_str::<CloudSecretsConfig>(&config).is_err());
    }
}

#[test]
fn typed_cloud_create_rejects_duplicate_recognized_fields_before_conversion() {
    for raw in [
        r#"{"source":"oci","source":"oci","reference":"alpine"}"#,
        r#"{"source":"oci","reference":"alpine","reference":"other"}"#,
        r#"{"image":{"type":"oci","reference":"alpine"},"image":{"type":"bind","path":"/tmp"}}"#,
        r#"{"source":"oci","reference":"alpine","name":"a","name":"b"}"#,
        r#"{"source":"oci","reference":"alpine","network":{"enabled":true,"enabled":false}}"#,
        r#"{"source":"oci","reference":"alpine","network":{"secrets":{"entries":[{"env_var":"KEY","placeholder":"$KEY","injection":{"headers":true,"headers":false}}]}}}"#,
    ] {
        assert!(serde_json::from_str::<CloudCreateSandboxRequest>(raw).is_err());
    }
}

#[test]
fn typed_cloud_secret_reader_preserves_current_query_spelling_inside_old_injection() {
    let entry: CloudSecretEntry = serde_json::from_str(
        r#"{"env_var":"KEY","placeholder":"$KEY","injection":{"query":true}}"#,
    )
    .unwrap();
    assert!(entry.substitution.query);
}

#[test]
fn typed_cloud_create_ignores_fields_from_inactive_sources_without_falling_back() {
    let request: CloudCreateSandboxRequest = serde_json::from_value(serde_json::json!({
        "source": "oci", "reference": "alpine", "path": 123,
        "format": "future", "image": null, "disk_snapshot_ref": false,
    }))
    .unwrap();
    assert_eq!(request.oci_reference(), Some("alpine"));
    for source in [
        serde_json::Value::Null,
        serde_json::json!("oci"),
        serde_json::json!("future"),
    ] {
        let raw =
            serde_json::json!({"source": source, "image": {"type":"oci","reference":"alpine"}});
        assert!(serde_json::from_value::<CloudCreateSandboxRequest>(raw).is_err());
    }
}

#[test]
fn cloud_snapshot_group_wire_types_round_trip() {
    let create = CloudCreateSnapshotRequest::Disk {
        snapshot: CloudSnapshotSpec {
            sandbox_id: Some("00000000-0000-0000-0000-000000000010".into()),
            name: "v1".into(),
            group: Some(CloudSnapshotGroupTarget::Create {
                name: "app-history".into(),
            }),
            dest_dir: None,
            labels: BTreeMap::from([("env".into(), "staging".into())]),
            force: false,
            record_integrity: false,
        },
    };
    let round_tripped: CloudCreateSnapshotRequest =
        serde_json::from_value(serde_json::to_value(&create).unwrap()).unwrap();
    let spec = round_tripped.snapshot_spec();
    assert_eq!(spec.name, "v1");
    assert_eq!(
        spec.group,
        Some(CloudSnapshotGroupTarget::Create {
            name: "app-history".into(),
        })
    );

    let head = CloudHeadUpdate {
        group_id: "00000000-0000-0000-0000-000000000020".into(),
        group: "app-history".into(),
        previous_snapshot_id: None,
        head_snapshot_id: Some("00000000-0000-0000-0000-000000000030".into()),
        head_name: Some("initial".into()),
        reason: CloudHeadUpdateReason::Initialized,
        changed: true,
    };
    let head_rt: CloudHeadUpdate =
        serde_json::from_value(serde_json::to_value(&head).unwrap()).unwrap();
    assert_eq!(head_rt, head);

    let info = CloudSnapshotGroupInfo {
        id: "00000000-0000-0000-0000-000000000020".into(),
        name: "app-history".into(),
        head_snapshot_id: head.head_snapshot_id,
        head_name: Some("initial".into()),
        head_digest: Some(
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        ),
        checkpoint_count: 1,
        storage_bytes: Some(1_048_576),
        source: Some(CloudSnapshotSourceBinding {
            sandbox_id: Some("00000000-0000-0000-0000-000000000010".into()),
            recorded_name: "web-1".into(),
            current_name: Some("web-1".into()),
            status: CloudSnapshotSourceStatus::Available,
        }),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    let info_rt: CloudSnapshotGroupInfo =
        serde_json::from_value(serde_json::to_value(&info).unwrap()).unwrap();
    assert_eq!(info_rt.name, "app-history");
    assert_eq!(info_rt.head_name.as_deref(), Some("initial"));
    assert_eq!(info_rt.head_snapshot_id, info.head_snapshot_id);
    assert_eq!(info_rt.head_digest, info.head_digest);
    assert_eq!(info_rt.storage_bytes, Some(1_048_576));
    assert_eq!(info_rt.source, info.source);

    let missing_source = CloudSnapshotSourceBinding {
        sandbox_id: None,
        recorded_name: "web-1".into(),
        current_name: None,
        status: CloudSnapshotSourceStatus::MissingSandbox,
    };
    let missing_json = serde_json::to_value(&missing_source).unwrap();
    assert!(missing_json["sandbox_id"].is_null());
    assert_eq!(
        serde_json::from_value::<CloudSnapshotSourceBinding>(missing_json).unwrap(),
        missing_source
    );

    let append = CloudCreateSnapshotRequest::Disk {
        snapshot: CloudSnapshotSpec {
            sandbox_id: None,
            name: "after-migrate".into(),
            group: Some(CloudSnapshotGroupTarget::Append {
                group_id: "00000000-0000-0000-0000-000000000020".into(),
            }),
            dest_dir: None,
            labels: Default::default(),
            force: false,
            record_integrity: false,
        },
    };
    let append_json = serde_json::to_value(&append).unwrap();
    assert_eq!(append_json["name"], "after-migrate");
    assert_eq!(
        append_json["group"]["group_id"],
        "00000000-0000-0000-0000-000000000020"
    );
    assert_eq!(append_json["group"]["mode"], "append");
    assert!(append_json.get("sandbox_id").is_none());
    assert!(
        serde_json::from_str::<CloudSnapshotGroupTarget>(
            r#"{"mode":"append","group_id":"00000000-0000-0000-0000-000000000020","name":"extra"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<CloudSnapshotGroupTarget>(
            r#"{"mode":"create","name":"app","group_id":"00000000-0000-0000-0000-000000000020"}"#
        )
        .is_err()
    );

    let patch_head = CloudUpdateSnapshotGroupRequest {
        head_snapshot_id: Some("00000000-0000-0000-0000-000000000031".into()),
    };
    assert_eq!(
        serde_json::to_value(&patch_head).unwrap(),
        serde_json::json!({ "head_snapshot_id": "00000000-0000-0000-0000-000000000031" })
    );
    assert_eq!(
        serde_json::from_str::<CloudUpdateSnapshotGroupRequest>(
            r#"{"head_snapshot_id":"00000000-0000-0000-0000-000000000031"}"#
        )
        .unwrap(),
        patch_head
    );
    let clear_head = CloudUpdateSnapshotGroupRequest {
        head_snapshot_id: None,
    };
    assert_eq!(
        serde_json::to_value(&clear_head).unwrap(),
        serde_json::json!({ "head_snapshot_id": null })
    );
    assert_eq!(
        serde_json::from_str::<CloudUpdateSnapshotGroupRequest>(r#"{"head_snapshot_id":null}"#)
            .unwrap(),
        clear_head
    );
    assert!(serde_json::from_str::<CloudUpdateSnapshotGroupRequest>(r#"{}"#).is_err());
    assert!(serde_json::from_str::<CloudUpdateSnapshotGroupRequest>(r#"{"foo":1}"#).is_err());
    assert!(serde_json::from_str::<CloudUpdateSnapshotGroupRequest>(r#"{"head":"v1"}"#).is_err());
    assert!(serde_json::from_str::<CloudUpdateSnapshotGroupRequest>(r#"[]"#).is_err());
    assert!(
        serde_json::from_str::<CloudUpdateSnapshotGroupRequest>(
            r#"{"head_snapshot_id":"v1","head_snapshot_id":"v2"}"#
        )
        .is_err()
    );
}

#[test]
fn cloud_compute_type_uses_performance_and_accepts_legacy_standard_alias() {
    let shared: CloudCompute = serde_json::from_str(r#"{"type":"shared"}"#).unwrap();
    assert_eq!(shared.compute_type, CloudComputeType::Shared);
    assert_eq!(
        serde_json::to_value(shared).unwrap(),
        serde_json::json!({"type": "shared"})
    );

    for raw in [r#"{"type":"performance"}"#, r#"{"type":"standard"}"#] {
        let compute: CloudCompute = serde_json::from_str(raw).unwrap();
        assert_eq!(compute.compute_type, CloudComputeType::Performance);
        assert_eq!(
            serde_json::to_value(compute).unwrap(),
            serde_json::json!({"type": "performance"})
        );
    }

    #[allow(deprecated)]
    let legacy = CloudComputeType::Standard;
    assert_eq!(legacy, CloudComputeType::Performance);

    assert!(serde_json::from_str::<CloudCompute>("{}").is_err());
    assert!(serde_json::from_str::<CloudCompute>(r#"{"type":"turbo"}"#).is_err());
}
