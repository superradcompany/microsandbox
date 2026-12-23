//! Unit tests for `microsandbox-uniffi` validation, UniFFI bridge client, C-ABI, and Cloud/Local parity.

use std::env;
use std::ffi::{CStr, CString, c_char, c_void};
use std::fs;
#[cfg(feature = "cloud")]
use std::io::{Read, Write};
#[cfg(feature = "cloud")]
use std::net::{TcpListener, TcpStream};
use std::process;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, ThreadId};

use microsandbox::sandbox::SandboxStatus;
#[cfg(feature = "cloud")]
use microsandbox_types::snapshot::cloud_manifest::Manifest;
use serde_json::{Value, json};

use crate::c_abi;
use crate::client::sandbox_status_wire;
use crate::{
    NativeBridgeClient, NativeBridgeError, NativeBridgeTransport, build_sandbox_config_json,
    has_cloud_runtime, has_local_runtime, sdk_version, validate_network_policy_json,
    validate_sandbox_name,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct MockNativeTransport {
    calls: Mutex<Vec<(String, String)>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl MockNativeTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl NativeBridgeTransport for MockNativeTransport {
    fn call(&self, method: String, params_json: String) -> Result<String, NativeBridgeError> {
        self.calls
            .lock()
            .unwrap()
            .push((method.clone(), params_json));
        let reply = match method.as_str() {
            "msb.sandbox.create" => json!({
                "sandboxId": "sbx-uniffi-1",
                "name": "mobile-demo",
                "createdAt": "2026-12-10T20:00:00Z"
            }),
            "msb.sandbox.info" => json!({
                "id": "sbx-uniffi-1",
                "name": "mobile-demo",
                "status": "running",
                "createdAt": "2026-12-10T20:00:00Z"
            }),
            "msb.sandbox.list" => json!({
                "items": [{
                    "id": "sbx-uniffi-1",
                    "name": "mobile-demo",
                    "status": "running"
                }],
                "nextCursor": null
            }),
            "msb.sandbox.metrics" => json!({
                "cpuPercent": 4.5,
                "memoryBytes": 12_000_000,
                "memoryLimitBytes": 134_217_728,
                "uptimeMs": 250
            }),
            "msb.volume.create" => json!({
                "id": "vol-1",
                "name": "cache",
                "kind": "dir",
                "quotaMib": 64
            }),
            _ => json!({}),
        };
        Ok(reply.to_string())
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn sandbox_status_wire_maps_paused_to_suspended() {
    assert_eq!(sandbox_status_wire(SandboxStatus::Running), "running");
    assert_eq!(sandbox_status_wire(SandboxStatus::Paused), "suspended");
    assert_eq!(sandbox_status_wire(SandboxStatus::Stopped), "stopped");
}

#[test]
fn job_logs_rejects_unknown_sources_with_invalid_config() {
    let transport = MockNativeTransport::new();
    let client = NativeBridgeClient::new(transport).expect("client");

    let err = client.job_logs(
        "mobile-demo".to_owned(),
        "job-1".to_owned(),
        Some(json!({ "sources": ["stdout", "bogus"] }).to_string()),
    );
    assert!(matches!(err, Err(NativeBridgeError::InvalidConfig { .. })));

    let err_non_str = client.job_logs(
        "mobile-demo".to_owned(),
        "job-1".to_owned(),
        Some(json!({ "sources": [123] }).to_string()),
    );
    assert!(matches!(
        err_non_str,
        Err(NativeBridgeError::InvalidConfig { .. })
    ));
}

#[test]
fn uniffi_validation_and_bridge_client_end_to_end() {
    assert!(!sdk_version().is_empty());
    assert!(validate_sandbox_name("valid-mobile-name".to_owned()).is_ok());
    assert!(validate_sandbox_name("".to_owned()).is_err());

    let policy_json = json!({
        "defaultEgress": "deny",
        "defaultIngress": "deny",
        "rules": [{
            "direction": "egress",
            "action": "allow",
            "protocols": ["tcp"],
            "ports": [{ "start": 443, "end": 443 }],
            "destination": { "kind": "domain", "domain": "api.example.com" }
        }]
    })
    .to_string();
    assert!(validate_network_policy_json(policy_json).is_ok());

    let bad_policy = json!({
        "defaultEgress": "deny",
        "defaultIngress": "deny",
        "rules": [{
            "direction": "egress",
            "action": "allow",
            "protocols": ["tcp"],
            "ports": [{ "start": 443, "end": 443 }],
            "destination": { "kind": "domain", "domain": "bad..domain!" }
        }]
    })
    .to_string();
    assert!(matches!(
        validate_network_policy_json(bad_policy),
        Err(NativeBridgeError::NetworkBuilder { .. })
    ));

    let transport = MockNativeTransport::new();
    let client = NativeBridgeClient::new(transport.clone()).expect("client");

    let spec = json!({
        "name": "mobile-demo",
        "image": "alpine",
        "cpus": 1,
        "memoryMib": 128,
        "network": { "enabled": false }
    })
    .to_string();
    let created: Value =
        serde_json::from_str(&client.create_sandbox(spec).expect("create")).unwrap();
    assert_eq!(created["name"], "mobile-demo");

    let listed: Value = serde_json::from_str(&client.list_sandboxes().expect("list")).unwrap();
    assert_eq!(listed["items"][0]["name"], "mobile-demo");

    let metrics: Value = serde_json::from_str(
        &client
            .sandbox_metrics("mobile-demo".to_owned())
            .expect("metrics"),
    )
    .unwrap();
    assert_eq!(metrics["memoryLimitBytes"], 134_217_728);

    let vol: Value = serde_json::from_str(
        &client
            .create_volume(json!({ "name": "cache", "kind": "dir", "quotaMib": 64 }).to_string())
            .expect("volume"),
    )
    .unwrap();
    assert_eq!(vol["name"], "cache");

    // Strict policy validation rejects malformed fields instead of rewriting them.
    assert!(
        validate_network_policy_json(
            json!({
                "defaultEgress": "allow",
                "rules": [{
                    "direction": "egress",
                    "action": "bogus",
                    "destination": { "kind": "any" }
                }]
            })
            .to_string(),
        )
        .is_err()
    );
    assert!(
        validate_network_policy_json(
            json!({
                "defaultEgress": "deny",
                "rules": [{
                    "direction": "egress",
                    "action": "allow",
                    "destination": { "kind": "unknown_kind" }
                }]
            })
            .to_string(),
        )
        .is_err()
    );
    assert!(
        validate_network_policy_json(
            json!({
                "defaultEgress": "deny",
                "rules": [{
                    "direction": "egress",
                    "action": "allow",
                    "ports": [{ "start": 99999, "end": 99999 }],
                    "destination": { "kind": "any" }
                }]
            })
            .to_string(),
        )
        .is_err()
    );
    assert!(matches!(
        validate_network_policy_json("42".to_owned()),
        Err(NativeBridgeError::InvalidConfig { .. })
    ));
    assert!(matches!(
        client.restore_snapshot(
            "missing-snap".to_owned(),
            Some(json!({ "security": true }).to_string()),
        ),
        Err(NativeBridgeError::InvalidConfig { .. })
    ));
    assert!(matches!(
        client.restore_snapshot(
            "missing-snap".to_owned(),
            Some(json!({ "networkPolicy": 42 }).to_string()),
        ),
        Err(NativeBridgeError::InvalidConfig { .. })
    ));
}

#[test]
fn inline_c_abi_callback_runs_on_caller_thread_and_rejects_null_reply() {
    struct State {
        caller: ThreadId,
        matched: AtomicBool,
        return_null: AtomicBool,
    }

    extern "C" fn cb(
        user_data: *mut c_void,
        _method: *const c_char,
        _params: *const c_char,
    ) -> *mut c_char {
        let state = unsafe { &*(user_data as *const State) };
        state
            .matched
            .store(thread::current().id() == state.caller, Ordering::SeqCst);
        if state.return_null.load(Ordering::SeqCst) {
            return ptr::null_mut();
        }
        CString::new(r#"{"items":[],"nextCursor":null}"#)
            .unwrap()
            .into_raw()
    }

    extern "C" fn free_cb(ptr: *mut c_char) {
        if !ptr.is_null() {
            let _ = unsafe { CString::from_raw(ptr) };
        }
    }

    let state = State {
        caller: thread::current().id(),
        matched: AtomicBool::new(false),
        return_null: AtomicBool::new(false),
    };
    let client = unsafe {
        c_abi::msb_ffi_client_new(
            cb,
            Some(free_cb),
            (&state as *const State as *mut State).cast(),
        )
    };
    assert!(!client.is_null());

    let ok_ptr = unsafe { c_abi::msb_ffi_client_list_sandboxes(client) };
    let ok_str = unsafe { CStr::from_ptr(ok_ptr) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { c_abi::msb_ffi_free_string(ok_ptr) };
    assert!(
        state.matched.load(Ordering::SeqCst),
        "C-ABI callback must run on caller thread for Dart isolateLocal"
    );
    assert!(ok_str.contains(r#""ok":true"#));

    state.return_null.store(true, Ordering::SeqCst);
    let err_ptr = unsafe { c_abi::msb_ffi_client_list_sandboxes(client) };
    let err_str = unsafe { CStr::from_ptr(err_ptr) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { c_abi::msb_ffi_free_string(err_ptr) };
    assert!(err_str.contains(r#""ok":false"#));

    unsafe { c_abi::msb_ffi_client_free(client) };
}

#[test]
fn runtime_capability_flags_and_constructors_match_compiled_features() {
    assert_eq!(has_local_runtime(), cfg!(feature = "local"));
    assert_eq!(has_cloud_runtime(), cfg!(feature = "cloud"));
    assert_eq!(
        c_abi::msb_ffi_has_local_runtime() != 0,
        cfg!(feature = "local")
    );
    assert_eq!(
        c_abi::msb_ffi_has_cloud_runtime() != 0,
        cfg!(feature = "cloud")
    );

    let test_home = env::temp_dir().join(format!("msb-uniffi-local-test-{}", process::id()));
    let _ = fs::remove_dir_all(&test_home);
    let local_opts = json!({ "home": test_home.to_string_lossy() }).to_string();
    let local_res = NativeBridgeClient::new_local(Some(local_opts));
    if cfg!(feature = "local") {
        let client = local_res.expect("local client should initialize when feature = local");
        let listed = client
            .list_sandboxes()
            .expect("list_sandboxes on LocalContext");
        let parsed: Value = serde_json::from_str(&listed).expect("valid JSON");
        assert!(parsed["items"].is_array());
        let snaps = client
            .list_snapshots()
            .expect("list_snapshots on LocalContext");
        let parsed_snaps: Value = serde_json::from_str(&snaps).expect("valid JSON");
        assert!(parsed_snaps["items"].is_array());
    } else {
        assert!(matches!(
            local_res,
            Err(NativeBridgeError::Unsupported { .. })
        ));
    }
    let _ = fs::remove_dir_all(&test_home);

    let cloud_res = NativeBridgeClient::new_cloud(Some(
        json!({
            "apiKey": "msb_test_key_123",
            "url": "https://api.microsandbox.invalid"
        })
        .to_string(),
    ));
    if cfg!(feature = "cloud") {
        assert!(
            cloud_res.is_ok(),
            "cloud client should initialize when feature = cloud"
        );
    } else {
        assert!(matches!(
            cloud_res,
            Err(NativeBridgeError::Unsupported { .. })
        ));
    }
}

#[test]
fn portable_config_forwards_runtime_and_metrics_sample_interval() {
    let built = build_sandbox_config_json(
        json!({
            "name": "wasm-metrics-test",
            "image": "alpine",
            "runtime": "wasm",
            "metricsSampleIntervalMs": 2345,
        })
        .to_string(),
    )
    .expect("valid wasm + metricsSampleIntervalMs spec");
    let parsed: Value = serde_json::from_str(&built).expect("valid JSON");
    assert_eq!(parsed["vm_backend"], "wasm");
    assert_eq!(parsed["runtime"]["metrics_sample_interval_ms"], 2345);
    assert_eq!(parsed["runtime"]["disable_metrics_sample"], false);

    let disabled_null = build_sandbox_config_json(
        json!({
            "name": "metrics-disabled-null",
            "image": "alpine",
            "metricsSampleIntervalMs": null,
        })
        .to_string(),
    )
    .expect("valid metricsSampleIntervalMs: null spec");
    let parsed_disabled: Value = serde_json::from_str(&disabled_null).expect("valid JSON");
    assert_eq!(parsed_disabled["runtime"]["disable_metrics_sample"], true);

    let bad_runtime = build_sandbox_config_json(
        json!({
            "name": "bad-runtime-test",
            "image": "alpine",
            "runtime": "bogus",
        })
        .to_string(),
    );
    assert!(matches!(
        bad_runtime,
        Err(NativeBridgeError::InvalidConfig { .. })
    ));
}

#[cfg(feature = "cloud")]
#[test]
fn cloud_services_and_snapshots_round_trip_over_uniffi_and_c_abi() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock cloud server");
    let addr = listener.local_addr().expect("mock addr");
    let stop_post_hit = Arc::new(AtomicBool::new(false));
    let stop_post_hit_srv = Arc::clone(&stop_post_hit);
    let uncached_stop_hit = Arc::new(AtomicBool::new(false));
    let uncached_stop_hit_srv = Arc::clone(&uncached_stop_hit);

    let server = thread::spawn(move || {
        let service_json = |status: &str, sandbox: &str, port: u16| {
            json!({
                "slug": "my-app",
                "url": "https://my-app.msb.run",
                "status": status,
                "target": { "sandbox": sandbox, "port": port },
                "created_at": "2026-06-01T12:00:00Z",
                "updated_at": "2026-06-01T12:05:00Z"
            })
            .to_string()
        };
        let wire_manifest = Manifest::from_bytes(
            br#"{"schema":1,"artifact":"snapshot","scope":"disk","created_at":"2026-06-01T12:00:00Z","parent":null,"image":{"ref":"docker.io/library/python:3.12","manifest_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"source_sandbox":"workshop","state":{"kind":"file","format":"raw","fstype":"ext4","upper":{"file":"upper.ext4","size_bytes":4096,"integrity":null}},"labels":{"env":"ci"},"extensions":{},"requires":[]}"#,
        )
        .expect("valid manifest");
        let manifest_digest = wire_manifest.digest().expect("manifest digest");
        let snap_json = json!({
            "kind": "disk",
            "name": "workshop-base",
            "location": { "type": "managed", "id": "snap-uuid-1" },
            "sandbox_id": "sb-uuid-1",
            "digest": manifest_digest,
            "size_bytes": 4096,
            "labels": { "env": "ci" },
            "created_at": "2026-06-01T12:00:00Z",
            "manifest": wire_manifest
        });

        let mut replaced_lookup_count = 0usize;
        let mut uncached_lookup_count = 0usize;
        let mut flaky_destroy_attempts = 0usize;
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");

            if path == "/__stop" {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                break;
            }

            let (status, extra_headers, body) = match (method, path) {
                ("GET", "/v1/services/missing") => (
                    "404 Not Found",
                    "",
                    json!({ "error": { "code": "service_not_found", "message": "service not found" } }).to_string(),
                ),
                ("POST", "/v1/services/unreachable-app/enable") => (
                    "422 Unprocessable Entity",
                    "Retry-After: 5\r\n",
                    json!({ "error": { "code": "target_unreachable", "message": "target unreachable" } }).to_string(),
                ),
                ("POST", "/v1/services/paused-app/enable") => (
                    "503 Service Unavailable",
                    "Retry-After: 12\r\n",
                    json!({ "error": { "code": "service_changes_paused", "message": "service changes paused" } }).to_string(),
                ),
                ("POST", "/v1/services/unknown-app/enable") => (
                    "503 Service Unavailable",
                    "",
                    json!({ "error": { "code": "internal_error", "message": "upstream timeout" } }).to_string(),
                ),
                ("POST", "/v1/services") => {
                    ("201 Created", "", service_json("enabled", "web-1", 8080))
                }
                ("GET", "/v1/services/my-app") => {
                    ("200 OK", "", service_json("enabled", "web-1", 8080))
                }
                ("GET", p) if p.starts_with("/v1/services") => (
                    "200 OK",
                    "",
                    json!({
                        "data": [serde_json::from_str::<Value>(&service_json("enabled", "web-1", 8080)).unwrap()],
                        "next_cursor": "cursor-2",
                        "has_more": true
                    })
                    .to_string(),
                ),
                ("PATCH", "/v1/services/my-app") => {
                    ("200 OK", "", service_json("enabled", "web-2", 9090))
                }
                ("POST", "/v1/services/my-app/disable") => {
                    ("200 OK", "", service_json("disabled", "web-2", 9090))
                }
                ("POST", "/v1/services/my-app/enable") => {
                    ("200 OK", "", service_json("enabled", "web-2", 9090))
                }
                ("DELETE", "/v1/services/my-app") => ("204 No Content", "", String::new()),
                ("GET", "/v1/snapshots/by-name/workshop-base")
                | ("GET", "/v1/snapshots/snap-uuid-1") => ("200 OK", "", snap_json.to_string()),
                ("GET", p) if p.starts_with("/v1/snapshots") => (
                    "200 OK",
                    "",
                    json!({
                        "data": [snap_json],
                        "next_cursor": null,
                        "has_more": false
                    })
                    .to_string(),
                ),
                ("DELETE", "/v1/snapshots/by-name/workshop-base")
                | ("DELETE", "/v1/snapshots/snap-uuid-1") => ("204 No Content", "", String::new()),
                ("DELETE", "/v1/snapshots/snap-missing-uuid") => (
                    "404 Not Found",
                    "",
                    json!({ "error": { "code": "snapshot_not_found", "message": "snapshot not found" } }).to_string(),
                ),
                ("GET", "/v1/snapshots/by-name/snap-missing-uuid")
                | ("DELETE", "/v1/snapshots/by-name/snap-missing-uuid") => {
                    panic!("remove_snapshot_by_id must never fall back to /by-name/ lookup");
                }
                ("GET", "/v1/sandboxes/by-name/workshop-target") => {
                    replaced_lookup_count += 1;
                    let (sb_id, sb_status) = if replaced_lookup_count == 1 {
                        ("sb-uuid-old", "running")
                    } else {
                        ("sb-uuid-new", "stopped")
                    };
                    (
                        "200 OK",
                        "",
                        json!({
                            "id": sb_id,
                            "org_id": "org-uuid-1",
                            "name": "workshop-target",
                            "slug": "workshop-target",
                            "status": sb_status,
                            "ephemeral": false,
                            "created_at": "2026-06-01T12:00:00Z"
                        })
                        .to_string(),
                    )
                }
                ("GET", "/v1/sandboxes/sb-uuid-old") => {
                    let st = if stop_post_hit_srv.load(Ordering::SeqCst) {
                        "stopped"
                    } else {
                        "running"
                    };
                    (
                        "200 OK",
                        "",
                        json!({
                            "id": "sb-uuid-old",
                            "org_id": "org-uuid-1",
                            "name": "workshop-target",
                            "slug": "workshop-target",
                            "status": st,
                            "ephemeral": false,
                            "created_at": "2026-06-01T12:00:00Z"
                        })
                        .to_string(),
                    )
                }
                ("POST", p) if p.starts_with("/v1/sandboxes/sb-uuid-old/stop") => {
                    stop_post_hit_srv.store(true, Ordering::SeqCst);
                    (
                        "200 OK",
                        "",
                        json!({
                            "id": "sb-uuid-old",
                            "org_id": "org-uuid-1",
                            "name": "workshop-target",
                            "slug": "workshop-target",
                            "status": "stopped",
                            "ephemeral": false,
                            "created_at": "2026-06-01T12:00:00Z"
                        })
                        .to_string(),
                    )
                }
                ("GET", "/v1/sandboxes/by-name/uncached-stop-target") => {
                    uncached_lookup_count += 1;
                    let (sb_id, sb_status) = if uncached_lookup_count == 1 {
                        ("sb-uncached-old", "running")
                    } else {
                        ("sb-uncached-new", "stopped")
                    };
                    (
                        "200 OK",
                        "",
                        json!({
                            "id": sb_id,
                            "org_id": "org-uuid-1",
                            "name": "uncached-stop-target",
                            "slug": "uncached-stop-target",
                            "status": sb_status,
                            "ephemeral": false,
                            "created_at": "2026-06-01T12:00:00Z"
                        })
                        .to_string(),
                    )
                }
                ("GET", "/v1/sandboxes/sb-uncached-old") => {
                    let st = if uncached_stop_hit_srv.load(Ordering::SeqCst) {
                        "stopped"
                    } else {
                        "running"
                    };
                    (
                        "200 OK",
                        "",
                        json!({
                            "id": "sb-uncached-old",
                            "org_id": "org-uuid-1",
                            "name": "uncached-stop-target",
                            "slug": "uncached-stop-target",
                            "status": st,
                            "ephemeral": false,
                            "created_at": "2026-06-01T12:00:00Z"
                        })
                        .to_string(),
                    )
                }
                ("POST", p) if p.starts_with("/v1/sandboxes/sb-uncached-old/stop") => {
                    uncached_stop_hit_srv.store(true, Ordering::SeqCst);
                    (
                        "200 OK",
                        "",
                        json!({
                            "id": "sb-uncached-old",
                            "org_id": "org-uuid-1",
                            "name": "uncached-stop-target",
                            "slug": "uncached-stop-target",
                            "status": "stopped",
                            "ephemeral": false,
                            "created_at": "2026-06-01T12:00:00Z"
                        })
                        .to_string(),
                    )
                }
                ("GET", "/v1/sandboxes/by-name/flaky-destroy") => (
                    "200 OK",
                    "",
                    json!({
                        "id": "sb-flaky-1",
                        "org_id": "org-uuid-1",
                        "name": "flaky-destroy",
                        "slug": "flaky-destroy",
                        "status": "stopped",
                        "ephemeral": false,
                        "created_at": "2026-06-01T12:00:00Z"
                    })
                    .to_string(),
                ),
                ("DELETE", "/v1/sandboxes/sb-flaky-1") => {
                    flaky_destroy_attempts += 1;
                    if flaky_destroy_attempts == 1 {
                        (
                            "503 Service Unavailable",
                            "",
                            json!({ "error": { "code": "unavailable", "message": "temporary outage" } })
                                .to_string(),
                        )
                    } else {
                        ("200 OK", "", json!({ "message": "deleted" }).to_string())
                    }
                }
                ("POST", p) if p.contains("/snapshots") => {
                    panic!("unexpected snapshot capture against replaced sandbox: {p}");
                }
                ("POST", p) if p.starts_with("/v1/sandboxes/sb-uuid-new/") => {
                    panic!("unexpected lifecycle mutation against replacement sandbox: {p}");
                }
                _ => (
                    "404 Not Found",
                    "",
                    json!({ "error": { "code": "not_found", "message": format!("unhandled {method} {path}") } }).to_string(),
                ),
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let opts = json!({
        "apiKey": "msb_test_key_123",
        "url": format!("http://{addr}")
    })
    .to_string();
    let client = NativeBridgeClient::new_cloud(Some(opts.clone())).expect("cloud client");

    // Port 0 and out-of-range limit rejected locally before network I/O.
    assert!(matches!(
        client.create_service("my-app".into(), "web-1".into(), 0),
        Err(NativeBridgeError::InvalidConfig { .. })
    ));
    assert!(matches!(
        client.list_services(Some(json!({ "limit": 0 }).to_string())),
        Err(NativeBridgeError::InvalidConfig { .. })
    ));

    // Cloud Service CRUD over UniFFI NativeBridgeClient.
    let created: Value = serde_json::from_str(
        &client
            .create_service("my-app".into(), "web-1".into(), 8080)
            .expect("create_service"),
    )
    .unwrap();
    assert_eq!(created["slug"], "my-app");
    assert_eq!(created["url"], "https://my-app.msb.run");
    assert_eq!(created["status"], "enabled");
    assert_eq!(created["target"]["sandbox"], "web-1");
    assert_eq!(created["target"]["port"], 8080);

    let fetched: Value =
        serde_json::from_str(&client.get_service("my-app".into()).expect("get_service")).unwrap();
    assert_eq!(fetched["slug"], "my-app");

    let page: Value = serde_json::from_str(
        &client
            .list_services(Some(json!({ "sandbox": "web-1", "limit": 10 }).to_string()))
            .expect("list_services"),
    )
    .unwrap();
    assert_eq!(page["services"].as_array().unwrap().len(), 1);
    assert_eq!(page["nextCursor"], "cursor-2");

    let updated: Value = serde_json::from_str(
        &client
            .update_service("my-app".into(), "web-2".into(), 9090)
            .expect("update_service"),
    )
    .unwrap();
    assert_eq!(updated["target"]["sandbox"], "web-2");
    assert_eq!(updated["target"]["port"], 9090);

    let disabled: Value = serde_json::from_str(
        &client
            .disable_service("my-app".into())
            .expect("disable_service"),
    )
    .unwrap();
    assert_eq!(disabled["status"], "disabled");

    let enabled: Value = serde_json::from_str(
        &client
            .enable_service("my-app".into())
            .expect("enable_service"),
    )
    .unwrap();
    assert_eq!(enabled["status"], "enabled");

    client
        .remove_service("my-app".into())
        .expect("remove_service");

    // Cloud Checkpoint / disk-snapshot CRUD over UniFFI NativeBridgeClient.
    let snaps: Value =
        serde_json::from_str(&client.list_snapshots().expect("list_snapshots")).unwrap();
    let items = snaps["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], "snap-uuid-1");
    assert_eq!(items[0]["name"], "workshop-base");
    assert_eq!(items[0]["scope"], "disk");
    assert_eq!(items[0]["sourceSandbox"], "workshop");

    let snap: Value = serde_json::from_str(
        &client
            .get_snapshot("workshop-base".into())
            .expect("get_snapshot"),
    )
    .unwrap();
    assert_eq!(snap["id"], "snap-uuid-1");
    assert_eq!(snap["sourceSandbox"], "workshop");

    // Volume path strings must never trigger recursive volume deletion.
    assert!(matches!(
        client.remove_snapshot("data/subdir".into()),
        Err(NativeBridgeError::InvalidConfig { .. })
    ));

    client
        .remove_snapshot("workshop-base".into())
        .expect("remove_snapshot");

    // Stale handle deletion by ID must never fall back to /by-name/ lookup.
    assert!(matches!(
        client.remove_snapshot_by_id("snap-missing-uuid".into()),
        Err(NativeBridgeError::SnapshotNotFound { .. })
    ));

    // Documented get -> stop -> second get (after replacement) -> snapshot on ORIGINAL handle
    // must keep per-handle identity isolated so a second lookup never redirects handle 1.
    let h1_json: Value = serde_json::from_str(
        &client
            .get_sandbox("workshop-target".into())
            .expect("get_sandbox h1"),
    )
    .unwrap();
    let h1 = h1_json["sandboxId"].as_str().unwrap().to_owned();
    assert_eq!(h1_json["name"], "workshop-target");
    assert_eq!(h1_json["info"]["status"], "running");
    client.stop_sandbox(h1.clone()).expect("stop_sandbox h1");
    assert!(
        stop_post_hit.load(Ordering::SeqCst),
        "stop_sandbox must actually issue POST /v1/sandboxes/{{id}}/stop"
    );
    // Second lookup returns the replacement sandbox with its own distinct handle.
    let h2_json: Value = serde_json::from_str(
        &client
            .get_sandbox("workshop-target".into())
            .expect("get_sandbox h2"),
    )
    .unwrap();
    let h2 = h2_json["sandboxId"].as_str().unwrap().to_owned();
    assert_ne!(h1, h2);
    assert_eq!(h2_json["info"]["status"], "stopped");
    // Snapshot AND restart on original handle h1 MUST STILL fail with SandboxReplaced even after h2 lookup!
    let replaced_err = client
        .sandbox_snapshot(h1.clone(), "should-fail".into(), None)
        .expect_err("capture on h1 must refuse a replaced sandbox identity even after h2 lookup");
    assert!(
        replaced_err.to_string().contains("replaced"),
        "expected SandboxReplaced error, got: {replaced_err}"
    );
    let restart_replaced_err = client
        .restart_sandbox(h1.clone())
        .expect_err("restart on h1 must refuse a replaced sandbox identity");
    assert!(
        restart_replaced_err.to_string().contains("replaced"),
        "expected SandboxReplaced error on restart, got: {restart_replaced_err}"
    );

    // Releasing a handle removes it from retained storage so it cannot grow without bound.
    client.release_sandbox_handle(h2.clone());
    assert!(matches!(
        client.sandbox_status(h2),
        Err(NativeBridgeError::SandboxNotFound { .. })
    ));

    // Failed destroy (HTTP 503) must NOT invalidate the handle before success.
    let flaky_json: Value = serde_json::from_str(
        &client
            .get_sandbox("flaky-destroy".into())
            .expect("get_sandbox flaky"),
    )
    .unwrap();
    let flaky_h = flaky_json["sandboxId"].as_str().unwrap().to_owned();
    assert!(
        client.destroy_sandbox(flaky_h.clone()).is_err(),
        "first destroy attempt returns 503"
    );
    assert_eq!(
        client
            .sandbox_status(flaky_h.clone())
            .expect("handle remains valid after failed destroy"),
        "stopped"
    );
    client
        .destroy_sandbox(flaky_h.clone())
        .expect("retry destroy succeeds");
    assert!(matches!(
        client.sandbox_status(flaky_h),
        Err(NativeBridgeError::SandboxNotFound { .. })
    ));

    // Uncached stop -> snapshot workflow (e.g. Dart) must also retain the stopped handle.
    client
        .stop_sandbox("uncached-stop-target".into())
        .expect("uncached stop_sandbox");
    assert!(
        uncached_stop_hit.load(Ordering::SeqCst),
        "uncached stop_sandbox must actually issue POST /v1/sandboxes/{{id}}/stop"
    );
    let uncached_err = client
        .sandbox_snapshot("uncached-stop-target".into(), "should-fail".into(), None)
        .expect_err("uncached stop -> snapshot must refuse a replaced sandbox");
    assert!(
        uncached_err.to_string().contains("replaced"),
        "expected SandboxReplaced error, got: {uncached_err}"
    );

    // Malformed snapshot options (including explicit nulls) must fail locally with InvalidConfig.
    for bad_opts in [
        "42",
        r#"{"name":null}"#,
        r#"{"full":null}"#,
        r#"{"recordIntegrity":null}"#,
        r#"{"guestFlush":null}"#,
        r#"{"labels":null}"#,
        r#"{"full":"yes"}"#,
        r#"{"guestFlush":"bogus"}"#,
        r#"{"labels":{"env":123}}"#,
        r#"{"unknownKey":true}"#,
    ] {
        assert!(
            matches!(
                client.sandbox_snapshot(
                    "workshop-target".into(),
                    "bad-opts".into(),
                    Some(bad_opts.to_owned()),
                ),
                Err(NativeBridgeError::InvalidConfig { .. })
            ),
            "expected InvalidConfig for malformed options: {bad_opts}"
        );
    }

    // Refused connection on a Service change maps to ConnectFailed (ChangeState::Unchanged).
    let dead_listener = TcpListener::bind("127.0.0.1:0").expect("bind dead port");
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let dead_client = NativeBridgeClient::new_cloud(Some(
        json!({
            "apiKey": "msb_test_key_123",
            "url": format!("http://{dead_addr}")
        })
        .to_string(),
    ))
    .expect("dead cloud client");
    assert!(matches!(
        dead_client.enable_service("my-app".into()),
        Err(NativeBridgeError::ConnectFailed { .. })
    ));

    // Service errors preserve structured codes and retry/outcome metadata.
    assert!(matches!(
        client.get_service("missing".into()),
        Err(NativeBridgeError::ServiceNotFound { .. })
    ));
    match client.enable_service("unreachable-app".into()) {
        Err(NativeBridgeError::ServiceError { metadata_json, .. }) => {
            let meta: Value = serde_json::from_str(&metadata_json).unwrap();
            assert_eq!(meta["slug"], "unreachable-app");
            assert_eq!(meta["reason"], "target_unreachable");
            assert_eq!(meta["changeState"], "unchanged");
            assert_eq!(meta["retryAfterMs"], 5_000);
        }
        other => panic!("expected ServiceError(target_unreachable), got {other:?}"),
    }
    match client.enable_service("paused-app".into()) {
        Err(NativeBridgeError::ServiceError { metadata_json, .. }) => {
            let meta: Value = serde_json::from_str(&metadata_json).unwrap();
            assert_eq!(meta["slug"], "paused-app");
            assert_eq!(meta["reason"], "service_changes_paused");
            assert_eq!(meta["changeState"], "unchanged");
            assert_eq!(meta["retryAfterMs"], 12_000);
        }
        other => panic!("expected ServiceError(service_changes_paused), got {other:?}"),
    }
    match client.enable_service("unknown-app".into()) {
        Err(NativeBridgeError::ServiceError { metadata_json, .. }) => {
            let meta: Value = serde_json::from_str(&metadata_json).unwrap();
            assert_eq!(meta["slug"], "unknown-app");
            assert_eq!(meta["reason"], "outcome_unknown");
            assert_eq!(meta["changeState"], "unknown");
        }
        other => panic!("expected ServiceError(outcome_unknown), got {other:?}"),
    }

    // C ABI round-trip (used by Dart SDK).
    let c_opts = CString::new(opts).unwrap();
    let ffi_client = unsafe { c_abi::msb_ffi_client_new_cloud(c_opts.as_ptr()) };
    assert!(!ffi_client.is_null());

    let c_slug = CString::new("my-app").unwrap();
    let c_sb = CString::new("web-1").unwrap();
    let raw_svc = unsafe {
        c_abi::msb_ffi_client_create_service(ffi_client, c_slug.as_ptr(), c_sb.as_ptr(), 8080)
    };
    let svc_env = unsafe { CStr::from_ptr(raw_svc) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { c_abi::msb_ffi_free_string(raw_svc) };
    let parsed_env: Value = serde_json::from_str(&svc_env).unwrap();
    assert_eq!(parsed_env["ok"], true);
    let inner: Value = serde_json::from_str(parsed_env["result"].as_str().unwrap()).unwrap();
    assert_eq!(inner["url"], "https://my-app.msb.run");

    let raw_snaps = unsafe { c_abi::msb_ffi_client_list_snapshots(ffi_client) };
    let snaps_env = unsafe { CStr::from_ptr(raw_snaps) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { c_abi::msb_ffi_free_string(raw_snaps) };
    let parsed_snaps_env: Value = serde_json::from_str(&snaps_env).unwrap();
    assert_eq!(parsed_snaps_env["ok"], true);

    // Malformed non-null UTF-8 in optional options must fail closed with INVALID_CONFIG.
    let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
    let raw_bad =
        unsafe { c_abi::msb_ffi_client_list_services(ffi_client, bad_utf8.as_ptr().cast()) };
    let bad_env: Value =
        serde_json::from_str(unsafe { CStr::from_ptr(raw_bad) }.to_str().unwrap()).unwrap();
    unsafe { c_abi::msb_ffi_free_string(raw_bad) };
    assert_eq!(bad_env["ok"], false);
    assert_eq!(bad_env["code"], "INVALID_CONFIG");

    // C ABI preserves structured ServiceError fields.
    let c_unreach = CString::new("unreachable-app").unwrap();
    let raw_se = unsafe { c_abi::msb_ffi_client_enable_service(ffi_client, c_unreach.as_ptr()) };
    let se_env: Value =
        serde_json::from_str(unsafe { CStr::from_ptr(raw_se) }.to_str().unwrap()).unwrap();
    unsafe { c_abi::msb_ffi_free_string(raw_se) };
    assert_eq!(se_env["ok"], false);
    assert_eq!(se_env["code"], "SERVICE_ERROR");
    assert_eq!(se_env["serviceError"]["reason"], "target_unreachable");
    assert_eq!(se_env["serviceError"]["changeState"], "unchanged");
    assert_eq!(se_env["serviceError"]["retryAfterMs"], 5_000);

    // C ABI handle lookup and release prevents retained-handle leaks in Dart.
    let c_flaky = CString::new("flaky-destroy").unwrap();
    let raw_get = unsafe { c_abi::msb_ffi_client_get_sandbox(ffi_client, c_flaky.as_ptr()) };
    let get_env: Value =
        serde_json::from_str(unsafe { CStr::from_ptr(raw_get) }.to_str().unwrap()).unwrap();
    unsafe { c_abi::msb_ffi_free_string(raw_get) };
    assert_eq!(get_env["ok"], true);
    let get_inner: Value = serde_json::from_str(get_env["result"].as_str().unwrap()).unwrap();
    let c_handle = CString::new(get_inner["sandboxId"].as_str().unwrap()).unwrap();

    let raw_rel =
        unsafe { c_abi::msb_ffi_client_release_sandbox_handle(ffi_client, c_handle.as_ptr()) };
    let rel_env: Value =
        serde_json::from_str(unsafe { CStr::from_ptr(raw_rel) }.to_str().unwrap()).unwrap();
    unsafe { c_abi::msb_ffi_free_string(raw_rel) };
    assert_eq!(rel_env["ok"], true);

    let raw_after = unsafe { c_abi::msb_ffi_client_sandbox_status(ffi_client, c_handle.as_ptr()) };
    let after_env: Value =
        serde_json::from_str(unsafe { CStr::from_ptr(raw_after) }.to_str().unwrap()).unwrap();
    unsafe { c_abi::msb_ffi_free_string(raw_after) };
    assert_eq!(after_env["ok"], false);
    assert_eq!(after_env["code"], "SANDBOX_NOT_FOUND");

    unsafe { c_abi::msb_ffi_client_free(ffi_client) };

    if let Ok(mut stop) = TcpStream::connect(addr) {
        let _ = stop.write_all(b"GET /__stop HTTP/1.1\r\nHost: localhost\r\n\r\n");
    }
    let _ = server.join();
}
