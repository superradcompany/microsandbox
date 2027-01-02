//! Exercise cloud stop completion through the public SDK against scripted HTTP responses.

use std::{sync::Arc, time::Duration};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use crate::context::{CloudCreateSandboxResponse, Context};
use crate::sandbox::{Sandbox, SandboxConfig, SandboxRecord};
use crate::test_support::fake_server::{FakeServer, respond};
use crate::{MicrosandboxError, test_support};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const ID: &str = "00000000-0000-0000-0000-000000000002";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn response(ephemeral: bool, status: &str) -> Value {
    json!({
        "id": ID, "org_id": "00000000-0000-0000-0000-000000000001",
        "name": "agent", "slug": "test-agent", "status": status,
        "ephemeral": ephemeral, "created_at": "2026-10-27T00:00:00Z"
    })
}

fn duplicate_stop() -> Value {
    json!({"error":{"code":"invalid_state_transition","message":"stop rejected"}})
}

async fn serve(
    script: Vec<(&'static str, u16, Value)>,
) -> (Arc<dyn Context>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = Arc::new(
        test_support::cloud_backend(
            format!("http://{}", listener.local_addr().unwrap()),
            "test-key",
        )
        .unwrap(),
    );
    let server = tokio::spawn(async move {
        for (method, status, body) in script {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let (method, suffix) = match method {
                "POST" => ("POST", "/stop?wait_for=stopped&wait_timeout=90"),
                "POST plain" => ("POST", "/stop"),
                "GET" => ("GET", ""),
                _ => panic!("unexpected method"),
            };
            assert_eq!(
                line.trim(),
                format!("{method} /v1/sandboxes/{ID}{suffix} HTTP/1.1")
            );
            let mut length = 0;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((key, value)) = line.split_once(':')
                    && key.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse::<usize>().unwrap();
                }
            }
            reader.read_exact(&mut vec![0; length]).await.unwrap();
            let body = body.to_string();
            reader.get_mut().write_all(format!(
                "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len(),
            ).as_bytes()).await.unwrap();
        }
    });
    (backend, server)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn cloud_stop_accepts_only_confirmed_ephemeral_deletion() {
    for handle_api in [false, true] {
        for ephemeral in [false, true] {
            for final_status in [200, 404, 401, 500] {
                let final_body = if final_status == 200 {
                    response(ephemeral, "stopped")
                } else {
                    json!({"error":{"message":"test failure"}})
                };
                let (backend, server) = serve(vec![
                    ("POST", 200, response(ephemeral, "stopping")),
                    ("GET", 200, response(ephemeral, "stopping")),
                    ("GET", final_status, final_body),
                ])
                .await;
                let cloud: CloudCreateSandboxResponse =
                    serde_json::from_value(response(ephemeral, "running")).unwrap();
                let result = if handle_api {
                    SandboxRecord::from_cloud(backend, cloud)
                        .unwrap()
                        .stop_with_timeout(Duration::from_secs(3))
                        .await
                } else {
                    Sandbox::from_cloud(backend, cloud, SandboxConfig::default())
                        .stop_with_timeout(Duration::from_secs(3))
                        .await
                };
                assert_eq!(
                    result.is_ok(),
                    final_status == 200 || (ephemeral && final_status == 404),
                    "{result:?}"
                );
                tokio::time::timeout(Duration::from_secs(1), server)
                    .await
                    .unwrap()
                    .unwrap();
            }
        }
    }
}

#[tokio::test]
async fn cloud_stop_waits_through_saving_state() {
    for handle_api in [false, true] {
        let (backend, server) = serve(vec![
            ("POST", 200, response(false, "stopping")),
            ("GET", 200, response(false, "saving_state")),
            ("GET", 200, response(false, "stopped")),
        ])
        .await;
        let cloud: CloudCreateSandboxResponse =
            serde_json::from_value(response(false, "running")).unwrap();

        let result = if handle_api {
            SandboxRecord::from_cloud(backend, cloud)
                .unwrap()
                .stop_with_timeout(Duration::from_secs(3))
                .await
        } else {
            Sandbox::from_cloud(backend, cloud, SandboxConfig::default())
                .stop_with_timeout(Duration::from_secs(3))
                .await
        };

        assert!(result.is_ok(), "{result:?}");
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn cloud_stop_polls_after_server_wait_expires_while_saving_state() {
    let (backend, server) = serve(vec![
        ("POST", 200, response(false, "saving_state")),
        ("GET", 200, response(false, "stopped")),
    ])
    .await;
    let cloud = serde_json::from_value(response(false, "running")).unwrap();

    let result = Sandbox::from_cloud(backend, cloud, SandboxConfig::default())
        .stop_with_timeout(Duration::from_secs(3))
        .await;

    assert!(result.is_ok(), "{result:?}");
    tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn cloud_stop_reports_recovery_decision_required() {
    let (backend, server) = serve(vec![
        ("POST", 200, response(false, "stopping")),
        ("GET", 200, response(false, "recovery_decision_required")),
    ])
    .await;
    let cloud = serde_json::from_value(response(false, "running")).unwrap();

    let result = tokio::time::timeout(
        Duration::from_secs(3),
        Sandbox::from_cloud(backend, cloud, SandboxConfig::default())
            .stop_with_timeout(Duration::from_secs(3)),
    )
    .await
    .expect("stop should report the recovery decision promptly");

    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("needs a recovery decision before it can stop")
    );
    tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn cloud_stop_reports_unrecognized_status() {
    let (backend, server) = serve(vec![
        ("POST", 200, response(false, "stopping")),
        ("GET", 200, response(false, "not_a_real_status")),
    ])
    .await;
    let cloud = serde_json::from_value(response(false, "running")).unwrap();

    let result = tokio::time::timeout(
        Duration::from_secs(3),
        Sandbox::from_cloud(backend, cloud, SandboxConfig::default())
            .stop_with_timeout(Duration::from_secs(3)),
    )
    .await
    .expect("stop should report the unrecognized status promptly");

    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("status this SDK does not recognize; upgrade the SDK")
    );
    tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn duplicate_stop_observes_shutdown_without_resubmitting() {
    for status in ["stopping", "saving_state", "stopped", "failed"] {
        let mut script = vec![
            ("POST", 409, duplicate_stop()),
            ("GET", 200, response(false, status)),
        ];
        if matches!(status, "stopping" | "saving_state") {
            script.push(("GET", 200, response(false, "stopped")));
        }
        let (backend, server) = serve(script).await;
        backend
            .as_cloud()
            .unwrap()
            .stop_complete(ID, false)
            .await
            .unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn duplicate_stop_preserves_rejection_for_a_running_sandbox() {
    for in_progress in [false, true] {
        let mut script = vec![("POST", 409, duplicate_stop())];
        if in_progress {
            script.push(("GET", 200, response(false, "stopping")));
        }
        script.push(("GET", 200, response(false, "running")));
        let (backend, server) = serve(script).await;
        let error = backend
            .as_cloud()
            .unwrap()
            .stop_complete(ID, false)
            .await
            .unwrap_err();
        assert!(
            matches!(error, MicrosandboxError::CloudHttp { status: 409, code: Some(code), .. } if code == "invalid_state_transition")
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn duplicate_stop_accepts_disappearance_only_for_a_known_ephemeral_id() {
    for ephemeral in [false, true] {
        let (backend, server) = serve(vec![
            ("POST", 409, duplicate_stop()),
            (
                "GET",
                404,
                json!({"error":{"code":"sandbox_not_found","message":"gone"}}),
            ),
        ])
        .await;
        let cloud = serde_json::from_value(response(ephemeral, "running")).unwrap();
        let sandbox = Sandbox::from_cloud(backend, cloud, SandboxConfig::default());
        let result = sandbox.stop().await;
        if ephemeral {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(MicrosandboxError::SandboxNotFound(_))));
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn cloud_stop_finishes_in_one_request_for_terminal_status() {
    for status in ["stopped", "failed"] {
        let (backend, server) = serve(vec![("POST", 200, response(false, status))]).await;
        backend
            .as_cloud()
            .unwrap()
            .stop_complete(ID, false)
            .await
            .unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn cloud_request_stop_does_not_wait_for_completion() {
    let (backend, server) = serve(vec![("POST plain", 200, response(false, "stopping"))]).await;
    let cloud = serde_json::from_value(response(false, "running")).unwrap();
    Sandbox::from_cloud(backend, cloud, SandboxConfig::default())
        .request_stop()
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn cloud_stop_retries_without_wait_only_on_bad_request() {
    let (backend, server) = serve(vec![
        (
            "POST",
            400,
            json!({"error":{"code":"invalid_request","message":"unknown wait_for"}}),
        ),
        ("POST plain", 200, response(false, "stopping")),
        ("GET", 200, response(false, "stopped")),
    ])
    .await;
    backend
        .as_cloud()
        .unwrap()
        .stop_complete(ID, false)
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn cloud_stop_does_not_hide_missing_targets_or_superseded_runs() {
    for (status, code) in [
        (404, "sandbox_not_found"),
        (409, "run_superseded"),
        (409, "run_generation_mismatch"),
        (500, "invalid_state_transition"),
    ] {
        let (backend, server) = serve(vec![(
            "POST",
            status,
            json!({"error":{"code":code,"message":"stop rejected"}}),
        )])
        .await;
        let cloud = serde_json::from_value(response(true, "running")).unwrap();
        let error = Sandbox::from_cloud(backend, cloud, SandboxConfig::default())
            .stop_with_timeout(Duration::from_secs(3))
            .await
            .unwrap_err();
        match status {
            404 => assert!(matches!(error, MicrosandboxError::SandboxNotFound(_))),
            _ => assert!(matches!(
                error,
                MicrosandboxError::CloudHttp { status: actual, code: Some(actual_code), .. } if actual == status && actual_code == code
            )),
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn cloud_stop_preserves_zero_budget_and_bounded_waiting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = Arc::new(
        test_support::cloud_backend(
            format!("http://{}", listener.local_addr().unwrap()),
            "test-key",
        )
        .unwrap(),
    );
    let cloud = serde_json::from_value(response(true, "running")).unwrap();
    let sandbox = Sandbox::from_cloud(backend, cloud, SandboxConfig::default());
    assert!(matches!(
        sandbox.stop_with_timeout(Duration::ZERO).await,
        Err(MicrosandboxError::StopTimeout { .. })
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
    assert!(matches!(
        sandbox.stop_with_timeout(Duration::from_millis(20)).await,
        Err(MicrosandboxError::StopTimeout { .. })
    ));
}

#[tokio::test]
async fn destroy_ephemeral_restore_allows_reusing_the_source_snapshot() {
    use crate::snapshot::SnapshotReference;

    let source = "00000000-0000-0000-0000-000000000301";
    let running = response(true, "running").to_string();
    let missing = r#"{"error":{"code":"sandbox_not_found","message":"gone"}}"#;
    let mut next = response(false, "running");
    next["id"] = "00000000-0000-0000-0000-000000000003".into();
    next["name"] = "second".into();
    let server = FakeServer::scripted(vec![
        respond(201, None, &running),
        respond(200, None, &running),
        respond(200, None, &running),
        respond(200, None, &response(true, "stopping").to_string()),
        respond(404, None, missing),
        respond(404, None, missing),
        respond(201, None, &next.to_string()),
    ])
    .await;
    let backend = server.backend();
    let sandboxes = backend.sandboxes();
    let restored = sandboxes
        .restore_ref(SnapshotReference::id(source))
        .name("agent")
        .ephemeral(true)
        .restore()
        .await
        .unwrap();

    restored.destroy().await.unwrap();
    let second = sandboxes
        .restore_ref(SnapshotReference::id(source))
        .name("second")
        .restore()
        .await
        .unwrap();
    assert_ne!(restored.id(), second.id());

    let requests = server.requests();
    assert_eq!(requests.len(), 7);
    for i in [0, 6] {
        assert_eq!(requests[i].method, "POST");
        assert_eq!(requests[i].target.split('?').next(), Some("/v1/sandboxes"));
        let body: Value = serde_json::from_str(&requests[i].body).unwrap();
        assert_eq!(body["disk_snapshot_ref"]["id"], source);
        assert_eq!(body["lifecycle"]["ephemeral"], i == 0);
    }
    assert_eq!(requests[3].method, "POST");
    assert_eq!(
        requests[3].target,
        format!("/v1/sandboxes/{ID}/stop?wait_for=stopped&wait_timeout=90")
    );
    assert_eq!(requests[4].method, "GET");
    assert_eq!(requests[4].target, format!("/v1/sandboxes/{ID}"));
    assert_eq!(requests[5].method, "DELETE");
    assert_eq!(requests[5].target, format!("/v1/sandboxes/{ID}"));
}

#[tokio::test]
async fn destroy_only_accepts_missing_ephemeral_sandboxes_after_stop() {
    let missing = r#"{"error":{"code":"sandbox_not_found","message":"gone"}}"#;
    for (ephemeral, status, expected_success) in [
        (true, "running", true),
        (false, "running", false),
        (true, "stopped", false),
    ] {
        let mut script = vec![respond(200, None, &response(ephemeral, status).to_string())];
        if status == "running" {
            script.push(respond(
                200,
                None,
                &response(ephemeral, "stopped").to_string(),
            ));
        }
        script.push(respond(404, None, missing));
        let server = FakeServer::scripted(script).await;
        let cloud = serde_json::from_value(response(ephemeral, status)).unwrap();
        let record = SandboxRecord::from_cloud(server.backend(), cloud).unwrap();
        let result = record.destroy().await;
        if expected_success {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(MicrosandboxError::SandboxNotFound(_))));
        }
    }

    let server = FakeServer::scripted(vec![respond(404, None, missing)]).await;
    let cloud = serde_json::from_value(response(true, "running")).unwrap();
    let sandbox = Sandbox::from_cloud(server.backend(), cloud, SandboxConfig::default());
    assert!(matches!(
        sandbox.destroy().await,
        Err(MicrosandboxError::SandboxNotFound(_))
    ));
    assert_eq!(server.only_request().method, "GET");
}

#[tokio::test]
async fn destroy_accepts_disappearance_between_refreshes_only_during_ephemeral_shutdown() {
    for (ephemeral, status, expected_success) in [
        (true, "stopping", true),
        (true, "saving_state", true),
        (false, "stopping", false),
        (true, "running", false),
        (true, "created", false),
    ] {
        let server = FakeServer::scripted(vec![
            respond(200, None, &response(ephemeral, status).to_string()),
            respond(
                404,
                None,
                r#"{"error":{"code":"sandbox_not_found","message":"gone"}}"#,
            ),
        ])
        .await;
        let cloud = serde_json::from_value(response(ephemeral, "running")).unwrap();
        let sandbox = Sandbox::from_cloud(server.backend(), cloud, SandboxConfig::default());

        let result = sandbox.destroy().await;

        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        for request in requests {
            assert_eq!(request.method, "GET");
            assert_eq!(request.target, "/v1/sandboxes/by-name/agent");
        }
        if expected_success {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(MicrosandboxError::SandboxNotFound(_))));
        }
    }
}

#[tokio::test]
async fn wait_accepts_disappearance_only_after_observing_ephemeral_shutdown() {
    for (ephemeral, status, expected_success) in [
        (true, "saving_state", true),
        (false, "stopping", false),
        (true, "running", false),
    ] {
        let server = FakeServer::scripted(vec![
            respond(200, None, &response(ephemeral, status).to_string()),
            respond(
                404,
                None,
                r#"{"error":{"code":"sandbox_not_found","message":"gone"}}"#,
            ),
        ])
        .await;
        let cloud = serde_json::from_value(response(ephemeral, "running")).unwrap();
        let sandbox = Sandbox::from_cloud(server.backend(), cloud, SandboxConfig::default());
        let result = sandbox.wait_until_stopped().await;
        if expected_success {
            assert_eq!(
                result.unwrap().status,
                crate::sandbox::SandboxStatus::Stopped
            );
        } else {
            assert!(matches!(result, Err(MicrosandboxError::SandboxNotFound(_))));
        }
    }
}

#[tokio::test]
async fn detached_job_on_stopped_remote_sandbox_makes_no_preparation_request() {
    let server = FakeServer::scripted(vec![respond(
        200,
        None,
        &response(false, "stopped").to_string(),
    )])
    .await;
    let sandbox = Sandbox::ctx(server.backend().as_ref())
        .get("agent")
        .await
        .unwrap();
    let error = sandbox
        .exec_detached("true", std::iter::empty::<String>())
        .await
        .err()
        .expect("managed jobs require a local runtime");
    assert_eq!(error.code(), "unsupported_feature");
    assert_eq!(server.only_request().method, "GET");
}
