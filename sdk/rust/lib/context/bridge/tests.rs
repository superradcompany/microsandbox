//! Unit tests for [`BridgeContext`] and portable spec translation.

#[cfg(feature = "net")]
use std::fs::File;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::future::BoxFuture;
use serde_json::{Value, json};

use super::context::{
    BridgeContext, RPC_SANDBOX_CREATE, RPC_SANDBOX_INFO, RPC_SANDBOX_LIST, RPC_SANDBOX_METRICS,
    RPC_SNAPSHOT_REMOVE, RPC_VOLUME_CREATE,
};
use super::transport::BridgeTransport;
use crate::MicrosandboxResult;
use crate::context::{Context, SnapshotOps};
use crate::size::SizeExt;
use crate::snapshot::SnapshotReference;

struct RecordingBridge {
    calls: Mutex<Vec<(String, Value)>>,
}

impl RecordingBridge {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
        })
    }
}

impl BridgeTransport for RecordingBridge {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, MicrosandboxResult<Value>> {
        self.calls
            .lock()
            .unwrap()
            .push((method.to_owned(), params.clone()));
        let method = method.to_owned();
        Box::pin(async move {
            match method.as_str() {
                RPC_SANDBOX_CREATE => Ok(json!({
                    "sandboxId": "sbx-1",
                    "name": "demo",
                    "createdAt": "2026-12-10T20:00:00Z"
                })),
                RPC_SANDBOX_INFO => Ok(json!({
                    "id": "sbx-1",
                    "name": "demo",
                    "status": "running",
                    "createdAt": "2026-12-10T20:00:00Z"
                })),
                RPC_SANDBOX_LIST => Ok(json!({
                    "items": [{
                        "id": "sbx-1",
                        "name": "demo",
                        "status": "running",
                        "createdAt": "2026-12-10T20:00:00Z"
                    }],
                    "nextCursor": null
                })),
                RPC_VOLUME_CREATE => Ok(json!({
                    "id": "vol-1",
                    "name": "data",
                    "kind": "dir",
                    "quotaMib": 64,
                    "labels": { "env": "mobile" }
                })),
                RPC_SANDBOX_METRICS => Ok(json!({
                    "cpuPercent": 12.5,
                    "memoryBytes": 16_000_000,
                    "memoryLimitBytes": 134_217_728,
                    "uptimeMs": 500
                })),
                _ => Ok(json!({})),
            }
        })
    }
}

#[tokio::test]
async fn bridge_context_drives_real_rust_sandbox_and_volume_builders() {
    let transport = RecordingBridge::new();
    let ctx = BridgeContext::new(transport.clone());

    let sb = ctx
        .sandboxes()
        .builder("demo")
        .image("alpine")
        .cpus(1)
        .memory(128.mib())
        .create()
        .await
        .expect("create sandbox via BridgeContext");
    assert_eq!(sb.name(), "demo");

    let vol = ctx
        .volumes()
        .builder("data")
        .quota(64.mib())
        .label("env", "mobile")
        .create()
        .await
        .expect("create volume via BridgeContext");
    assert_eq!(vol.name(), "data");

    let page = ctx
        .sandboxes()
        .list()
        .await
        .expect("list sandboxes via BridgeContext");
    assert_eq!(page.sandboxes.len(), 1);
    assert_eq!(page.sandboxes[0].name(), "demo");

    let metrics = sb.metrics().await.expect("metrics via BridgeContext");
    assert_eq!(metrics.memory_limit_bytes, 134_217_728);
    assert_eq!(metrics.uptime, Duration::from_millis(500));

    {
        let recorded = transport.calls.lock().unwrap();
        assert_eq!(recorded[0].0, RPC_SANDBOX_CREATE);
        assert_eq!(recorded[1].0, RPC_VOLUME_CREATE);
        assert_eq!(recorded[2].0, RPC_SANDBOX_LIST);
        assert!(recorded.iter().any(|(m, _)| m == RPC_SANDBOX_INFO));
        assert!(recorded.iter().any(|(m, _)| m == RPC_SANDBOX_METRICS));
    }

    // Removal clears cached local config state.
    assert!(ctx.lookup_sandbox("demo").1.is_some());
    ctx.sandboxes()
        .remove("demo")
        .await
        .expect("remove sandbox via BridgeContext");
    assert!(ctx.lookup_sandbox("demo").1.is_none());
}

#[tokio::test]
async fn bridge_context_snapshot_remove_sends_reference_value() {
    let transport = RecordingBridge::new();
    let ctx = BridgeContext::new(transport.clone());
    let backend: Arc<dyn Context> = ctx.clone();

    ctx.remove(backend, SnapshotReference::auto("snap-123"), false)
        .await
        .expect("remove snapshot via BridgeContext");

    let recorded = transport.calls.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, RPC_SNAPSHOT_REMOVE);
    assert_eq!(recorded[0].1, json!({ "name": "snap-123" }));
}

#[tokio::test]
async fn bridge_context_rejects_malformed_host_replies() {
    struct MalformedBridge;
    impl BridgeTransport for MalformedBridge {
        fn call<'a>(
            &'a self,
            method: &'a str,
            _params: Value,
        ) -> BoxFuture<'a, MicrosandboxResult<Value>> {
            let method = method.to_owned();
            Box::pin(async move {
                match method.as_str() {
                    RPC_SANDBOX_CREATE => Ok(json!({ "name": "bad" })), // missing sandboxId
                    RPC_SANDBOX_INFO => Ok(json!({ "name": "bad", "status": "bogus" })),
                    _ => Ok(json!({})),
                }
            })
        }
    }

    let ctx = BridgeContext::new(Arc::new(MalformedBridge));
    assert!(
        ctx.sandboxes()
            .builder("bad")
            .image("alpine")
            .create()
            .await
            .is_err()
    );
    assert!(ctx.sandboxes().get("bad").await.is_err());
}

#[tokio::test]
async fn portable_spec_rejects_invalid_supplied_values_before_creation() {
    let transport = RecordingBridge::new();
    let ctx = BridgeContext::new(transport.clone());

    for (field, invalid) in [
        ("volumes", json!([{"kind":"bind","guest":"/data"}])),
        (
            "volumes",
            json!([{"kind":"bind","host":" ","guest":"/data"}]),
        ),
        ("volumes", json!([{"kind":"named","guest":"/data"}])),
        (
            "volumes",
            json!([{"kind":"named","name":"","guest":"/data"}]),
        ),
        ("volumes", json!([{"kind":"other","guest":"/data"}])),
        (
            "volumes",
            json!([{"kind":"tmpfs","guest":"/data","readonly":"false"}]),
        ),
        (
            "volumes",
            json!([{"kind":"tmpfs","guest":"/data","sizeMib":-1}]),
        ),
        ("rlimits", json!([{"resource":"nofile","soft":1}])),
        ("rlimits", json!([{"resource":"nofile","soft":2,"hard":1}])),
        ("cpus", json!(-1)),
        ("cpus", json!(256)),
        ("maxCpus", json!(0)),
        ("memoryMib", json!(1.2)),
        ("maxMemoryMib", json!(4294967296_u64)),
    ] {
        let input = json!({"name":"demo","image":"alpine", (field):invalid});
        let err = super::build_portable_sandbox_config(ctx.clone(), &input)
            .await
            .err()
            .unwrap();
        assert_eq!(super::bridge_error_code(&err), "INVALID_CONFIG");
        assert!(err.to_string().contains(field), "{err}");
    }
    assert!(transport.calls.lock().unwrap().is_empty());
}

#[cfg(feature = "net")]
#[tokio::test]
async fn portable_fixture_matches_builders_and_indexed_errors() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../../packages/protocol-fixtures/portable-v1.json"
    ))
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let disk = dir.path().join("data.img");
    File::create(&disk).unwrap().set_len(1024 * 1024).unwrap();
    let mut spec = fixture["sandbox"].clone();
    for mount in spec["volumes"].as_array_mut().unwrap() {
        match mount["kind"].as_str() {
            Some("disk") => mount["host"] = json!(disk),
            Some("bind") => mount["host"] = json!(dir.path()),
            _ => {}
        }
    }

    let config =
        super::build_portable_sandbox_config(BridgeContext::new(RecordingBridge::new()), &spec)
            .await
            .unwrap();
    assert_eq!(config.spec.mounts.len(), 6);
    for case in fixture["policies"].as_array().unwrap() {
        let policy = super::parse_portable_network_policy(&case["input"]).unwrap();
        assert_eq!(json!(policy.default_ingress), case["defaultIngress"]);
        assert_eq!(json!(policy.default_egress), case["defaultEgress"]);
    }
    for (field, input) in [
        (
            "nameservers[1]",
            json!({"dns":{"nameservers":["1.1.1.1","invalid address"]}}),
        ),
        (
            "ports[0]",
            json!({"ports":[{"host":80,"guest":8080,"protocol":"sctp"}]}),
        ),
    ] {
        let err = super::parse_portable_network_config(&input).unwrap_err();
        assert_eq!(super::bridge_error_code(&err), fixture["error"]["code"]);
        assert!(err.to_string().contains(field), "{err}");
    }

    let mut secret_json = fixture["snapshot"]["secret"].clone();
    secret_json["value"] = json!("sk-test-fixture-value");
    let net_cfg =
        super::parse_portable_network_config(&json!({ "secrets": [secret_json] })).unwrap();
    assert_eq!(net_cfg.secrets.secrets.len(), 1);
    let entry = &net_cfg.secrets.secrets[0];
    assert_eq!(entry.env_var, "API_TOKEN");
    assert_eq!(entry.allowed_hosts.len(), 2);
    assert_eq!(entry.passthrough_hosts.len(), 1);
    assert!(entry.substitution.headers);
    assert_eq!(
        entry.substitution.header_fields,
        vec!["authorization".to_string()]
    );
    assert!(entry.substitution.query);
    assert!(!entry.substitution.body);

    // Explicit `allowAnyHost: true` + `headers: false` must be preserved.
    let restricted_net = super::parse_portable_network_config(&json!({
        "secrets": [{
            "envVar": "OTHER_TOKEN",
            "value": "sk-other",
            "allowAnyHost": true,
            "substitution": { "headers": false, "headerFields": [], "query": false, "body": true }
        }]
    }))
    .unwrap();
    let other = &restricted_net.secrets.secrets[0];
    assert_eq!(other.allowed_hosts.len(), 1);
    assert!(!other.substitution.headers);
    assert!(other.substitution.body);
}

#[tokio::test]
async fn portable_sandbox_serialization_preserves_execution_mounts_and_secrets() {
    let transport = RecordingBridge::new();
    let ctx: Arc<dyn Context> = BridgeContext::new(transport);
    let spec = json!({
        "name": "portable-roundtrip",
        "image": "alpine",
        "cpus": 2,
        "memoryMib": 192,
        "hostname": "guest-host",
        "workdir": "/tmp",
        "user": "1000",
        "shell": "/bin/ash",
        "env": { "APP_ENV": "prod" },
        "volumes": [
            { "kind": "named", "name": "cache", "guest": "/cache", "readonly": true, "namedMode": "create", "namedKind": "dir", "quotaMib": 16, "overrideUid": 123, "overrideGid": 456 },
            { "kind": "named", "name": "diskvol", "guest": "/disk", "namedMode": "ensure-exists", "namedKind": "disk", "sizeMib": 32 }
        ],
        "init": { "cmd": "/sbin/my-init", "args": ["--fast"], "env": { "INIT_MODE": "1" } },
        "patches": [
            { "kind": "text", "path": "/etc/hello.txt", "content": "hi-from-rust", "replace": true }
        ],
        "rootDisk": { "kind": "flat", "sizeMib": 96 },
        "security": "restricted",
        "network": {
            "enabled": true,
            "strict": true,
            "tls": { "enabled": true, "blockQuic": false },
            "secrets": [{
                "envVar": "API_TOKEN",
                "value": "sk-live-test",
                "placeholder": "msb-ph",
                "allowedHosts": ["api.example.com"],
                "allowedHostPatterns": ["*.api.example.com"],
                "passthroughHosts": ["proxy.example.com"],
                "substitution": { "headers": true, "headerFields": ["authorization"], "query": false, "body": false }
            }]
        }
    });
    let built = super::build_portable_sandbox_config(Arc::clone(&ctx), &spec)
        .await
        .unwrap();
    let wire = super::portable::sandbox_config_to_portable_json(&built).unwrap();

    assert_eq!(wire["name"], "portable-roundtrip");
    assert_eq!(wire["image"], "alpine");
    assert_eq!(wire["cpus"], 2);
    assert_eq!(wire["memoryMib"], 192);
    assert_eq!(wire["hostname"], "guest-host");
    assert_eq!(wire["workdir"], "/tmp");
    assert_eq!(wire["user"], "1000");
    assert_eq!(wire["shell"], "/bin/ash");
    assert_eq!(wire["env"]["APP_ENV"], "prod");
    assert_eq!(wire["security"], "restricted");
    assert_eq!(wire["init"]["cmd"], "/sbin/my-init");
    assert_eq!(wire["init"]["args"][0], "--fast");
    assert_eq!(wire["init"]["env"]["INIT_MODE"], "1");
    assert_eq!(wire["patches"][0]["kind"], "text");
    assert_eq!(wire["patches"][0]["path"], "/etc/hello.txt");
    assert_eq!(wire["patches"][0]["content"], "hi-from-rust");
    assert_eq!(wire["rootDisk"]["kind"], "flat");
    assert_eq!(wire["rootDisk"]["sizeMib"], 96);
    assert_eq!(wire["network"]["tls"]["blockQuic"], false);

    // Also verify tmpfs rootDisk round-trips cleanly without patches.
    let tmpfs_spec = json!({
        "name": "portable-tmpfs",
        "image": "alpine",
        "rootDisk": { "kind": "tmpfs", "sizeMib": 64 }
    });
    let tmpfs_built = super::build_portable_sandbox_config(Arc::clone(&ctx), &tmpfs_spec)
        .await
        .unwrap();
    let tmpfs_wire = super::portable::sandbox_config_to_portable_json(&tmpfs_built).unwrap();
    assert_eq!(tmpfs_wire["rootDisk"]["kind"], "tmpfs");
    assert_eq!(tmpfs_wire["rootDisk"]["sizeMib"], 64);

    // Existing named mount with default namedKind="dir" (emitted by TS/Swift/Kotlin builders)
    // must validate cleanly, while conflicting top-level vs nested rootDisk must fail.
    let existing_named = super::build_portable_sandbox_config(
        Arc::clone(&ctx),
        &json!({
            "name": "portable-existing-named",
            "image": "alpine",
            "volumes": [{ "kind": "named", "name": "before", "guest": "/before", "namedMode": "existing", "namedKind": "dir" }]
        }),
    )
    .await
    .unwrap();
    let existing_wire = super::portable::sandbox_config_to_portable_json(&existing_named).unwrap();
    assert_eq!(existing_wire["volumes"][0]["namedMode"], "existing");

    let recorded_events = super::build_portable_sandbox_config(
        Arc::clone(&ctx),
        &json!({
            "name": "portable-events",
            "image": "alpine",
            "recordEvents": [
                "network",
                { "category": "network", "kind": "dns", "outcomes": ["denied"] }
            ]
        }),
    )
    .await
    .unwrap();
    assert!(recorded_events.records_network_policy_events());
    let recorded_wire = super::portable::sandbox_config_to_portable_json(&recorded_events).unwrap();
    assert_eq!(recorded_wire["recordEvents"].as_array().unwrap().len(), 2);
    assert_eq!(recorded_wire["recordEvents"][1]["kind"], "dns");

    // Custom nat64Prefix and sandbox-wide secretPassthroughHosts round-trip through portable JSON,
    // and unrepresentable multi-prefix / empty nat64_prefixes fail explicitly.
    let net_custom = super::build_portable_sandbox_config(
        Arc::clone(&ctx),
        &json!({
            "name": "portable-net-custom",
            "image": "alpine",
            "network": {
                "enabled": true,
                "nat64Prefix": "2001:db8:64::/96",
                "secretPassthroughHosts": ["proxy.example.com", "*.internal.example.com"]
            }
        }),
    )
    .await
    .unwrap();
    let net_custom_wire = super::portable::sandbox_config_to_portable_json(&net_custom).unwrap();
    assert_eq!(
        net_custom_wire["network"]["nat64Prefix"],
        "2001:db8:64::/96"
    );
    assert_eq!(
        net_custom_wire["network"]["secretPassthroughHosts"],
        json!(["proxy.example.com", "*.internal.example.com"])
    );
    let mut multi_nat64 = net_custom.clone();
    multi_nat64
        .spec
        .network
        .nat64_prefixes
        .push("2001:db8:65::/96".parse().unwrap());
    assert!(matches!(
        super::portable::sandbox_config_to_portable_json(&multi_nat64),
        Err(crate::MicrosandboxError::InvalidConfig(_))
    ));
    let mut empty_nat64 = net_custom;
    empty_nat64.spec.network.nat64_prefixes.clear();
    assert!(matches!(
        super::portable::sandbox_config_to_portable_json(&empty_nat64),
        Err(crate::MicrosandboxError::InvalidConfig(_))
    ));

    // Invalid rootDisk combinations must fail instead of silently discarding caller options.
    for bad in [
        json!({ "name": "bad-rd-1", "image": "alpine", "rootDisk": { "kind": "tmpfs", "path": "/tmp/x.img" } }),
        json!({ "name": "bad-rd-2", "image": "alpine", "rootDisk": { "kind": "tmpfs", "format": "raw" } }),
        json!({ "name": "bad-rd-3", "imageConfig": { "kind": "bind", "path": "/tmp/root" }, "rootDisk": { "kind": "tmpfs", "sizeMib": 32 } }),
        json!({ "name": "bad-rd-4", "image": "alpine", "volumes": [{ "kind": "named", "name": "v", "guest": "/v", "namedMode": "existing", "quotaMib": 4 }] }),
        json!({ "name": "bad-rd-5", "image": "alpine", "rootDisk": { "kind": "tmpfs", "sizeMib": 64 }, "imageConfig": { "kind": "oci", "reference": "alpine", "rootDisk": { "kind": "flat", "sizeMib": 96 } } }),
        json!({ "name": "bad-init-cwd", "image": "alpine", "init": { "cmd": "/sbin/init", "cwd": "/tmp" } }),
        json!({ "name": "bad-uid-only", "image": "alpine", "volumes": [{ "kind": "owned", "guest": "/own", "overrideUid": 123 }] }),
    ] {
        let err = super::build_portable_sandbox_config(Arc::clone(&ctx), &bad)
            .await
            .unwrap_err();
        assert_eq!(
            super::bridge_error_code(&err),
            "INVALID_CONFIG",
            "{bad}: {err}"
        );
    }

    assert_eq!(wire["volumes"][0]["kind"], "named");
    assert_eq!(wire["volumes"][0]["name"], "cache");
    assert_eq!(wire["volumes"][0]["guest"], "/cache");
    assert_eq!(wire["volumes"][0]["readonly"], true);
    assert_eq!(wire["volumes"][0]["namedMode"], "create");
    assert_eq!(wire["volumes"][0]["namedKind"], "dir");
    assert_eq!(wire["volumes"][0]["quotaMib"], 16);
    assert_eq!(wire["volumes"][0]["overrideUid"], 123);
    assert_eq!(wire["volumes"][0]["overrideGid"], 456);
    assert_eq!(wire["volumes"][1]["namedMode"], "ensure-exists");
    assert_eq!(wire["volumes"][1]["namedKind"], "disk");
    assert_eq!(wire["volumes"][1]["sizeMib"], 32);
    assert_eq!(wire["network"]["strict"], true);
    assert_eq!(wire["network"]["secrets"][0]["envVar"], "API_TOKEN");
    assert_eq!(wire["network"]["secrets"][0]["value"], "sk-live-test");
    assert_eq!(
        wire["network"]["secrets"][0]["allowedHosts"][0],
        "api.example.com"
    );
    assert_eq!(
        wire["network"]["secrets"][0]["allowedHostPatterns"][0],
        "*.api.example.com"
    );
    assert_eq!(
        wire["network"]["secrets"][0]["passthroughHosts"][0],
        "proxy.example.com"
    );
    assert_eq!(
        wire["network"]["secrets"][0]["substitution"]["headerFields"][0],
        "authorization"
    );
}

#[test]
fn portable_volume_config_rejects_malformed_fields_and_uses_builder() {
    let valid = super::build_portable_volume_config(&json!({
        "name": "vol-ok",
        "kind": "dir",
        "quotaMib": 64,
        "labels": { "team": "infra" }
    }))
    .unwrap();
    assert_eq!(valid.name, "vol-ok");
    assert_eq!(valid.quota_mib, Some(64));
    assert_eq!(valid.labels, vec![("team".to_owned(), "infra".to_owned())]);

    for bad in [
        json!(["foo", "dir", null, null, {}]),
        json!("not-an-object"),
        json!({ "name": "vol-bad", "quotaMib": "not-a-number" }),
        json!({ "name": "vol-bad", "quotaMib": -5 }),
        json!({ "name": "vol-bad", "quotaMib": 0 }),
        json!({ "name": "vol-bad", "sizeMib": "huge" }),
        json!({ "name": "vol-bad", "kind": "tmpfs" }),
        json!({ "name": "vol-bad", "labels": { "bad": 123 } }),
        json!({ "name": "vol-bad", "unknownField": true }),
    ] {
        let err = super::build_portable_volume_config(&bad).unwrap_err();
        assert_eq!(
            super::bridge_error_code(&err),
            "INVALID_CONFIG",
            "{bad}: {err}"
        );
    }
}
