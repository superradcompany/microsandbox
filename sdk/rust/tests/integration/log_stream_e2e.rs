//! End-to-end tests for log capture against a real microVM.
//!
//! Unlike `log_stream.rs` (which drives the engine against synthetic
//! on-disk layouts), these tests boot an alpine sandbox, run a real
//! exec session, and validate that the relay tap → `exec.log` →
//! `log_stream` / `read_logs` pipeline carries the produced bytes
//! through to a consumer with the right source tag, session id, and
//! cursor semantics.
//!
//! These tests require KVM (or libkrun on macOS). The `#[msb_test]`
//! attribute marks them `#[ignore]`, so plain `cargo test --workspace`
//! skips them. Run them via:
//!
//!     cargo nextest run -p microsandbox --test integration --run-ignored=only log_stream_e2e::

#[cfg(all(unix, feature = "local"))]
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use futures::{StreamExt, TryStreamExt};
use microsandbox::Sandbox;
#[cfg(feature = "local")]
use microsandbox::logs::log_dir_for;
use microsandbox::logs::{LogOptions, LogSource, LogStreamOptions, LogStreamStart};
#[cfg(feature = "local")]
use microsandbox::sandbox::DeploymentProfile;
#[cfg(feature = "local")]
use serde_json::Value;
use test_utils::msb_test;

const ALPINE: &str = "ghcr.io/superradcompany/ci/alpine";

async fn stop_and_remove(name: &str) {
    let handle = Sandbox::get(name).await.expect("get");
    handle.stop().await.expect("stop");
    Sandbox::remove(name).await.expect("remove");
}

/// Each event must reference the labels for its own boot, even after a live edit.
#[cfg(feature = "local")]
#[msb_test]
async fn runtime_snapshots_match_the_multi_tenant_boot() {
    let name = "log-stream-e2e-identity";
    let sandbox = Sandbox::builder(name)
        .image(ALPINE)
        .cpus(1)
        .memory(512)
        .deployment_profile(DeploymentProfile::MultiTenant)
        .log_level(microsandbox::LogLevel::Info)
        .label("team", "payments")
        .replace()
        .create()
        .await
        .expect("create sandbox");

    let logs = log_dir_for(name);
    let boot_path = logs.with_file_name("runtime").join("runtime-boot-id");
    let first_boot = std::fs::read_to_string(&boot_path).expect("first boot identity");
    sandbox
        .modify()
        .label("team", "ops")
        .apply()
        .await
        .expect("change labels live");

    let restarted = sandbox.restart().await.expect("restart");
    let second_boot = std::fs::read_to_string(&boot_path).expect("second boot identity");
    restarted.stop().await.expect("stop");
    let contents = std::fs::read_to_string(logs.join("runtime.v2.jsonl"));
    Sandbox::remove(name).await.expect("remove");

    assert_ne!(first_boot.trim(), second_boot.trim());
    let contents = contents.expect("structured runtime log");
    let mut snapshots = Vec::new();
    let mut offset = 0;
    let mut snapshot_offset = None;
    for line in contents
        .split_inclusive('\n')
        .filter(|line| line.ends_with('\n'))
    {
        let row: Value = serde_json::from_str(line).expect("valid JSONL");
        if row.get("labels").is_some() {
            assert_eq!(row["sandbox.name"], name);
            snapshots.push(row);
            snapshot_offset = Some(offset);
        } else {
            let reference = row["label_offset"].as_u64().expect("event label offset");
            assert_eq!(Some(reference), snapshot_offset);
        }
        offset += line.len() as u64;
    }

    // The first boot has startup, registered and relabeled snapshots.
    // Restarting with unchanged labels still needs a new boot and run ID.
    assert_eq!(snapshots.len(), 5, "{snapshots:?}");
    for (snapshot, boot, team) in [
        (&snapshots[0], &first_boot, "payments"),
        (&snapshots[1], &first_boot, "payments"),
        (&snapshots[2], &first_boot, "ops"),
        (&snapshots[3], &second_boot, "ops"),
        (&snapshots[4], &second_boot, "ops"),
    ] {
        assert_eq!(snapshot["sandbox.boot_id"], boot.trim());
        assert_eq!(snapshot["labels"]["team"], team);
        assert_eq!(snapshot["sandbox.id"], snapshots[0]["sandbox.id"]);
    }
    assert!(snapshots[0]["sandbox.id"].is_number());
    assert!(snapshots[0]["sandbox.run_id"].is_null());
    assert!(snapshots[1]["sandbox.run_id"].is_number());
    assert_eq!(
        snapshots[1]["sandbox.run_id"],
        snapshots[2]["sandbox.run_id"]
    );
    assert!(snapshots[3]["sandbox.run_id"].is_null());
    assert!(snapshots[4]["sandbox.run_id"].is_number());
    assert_ne!(
        snapshots[1]["sandbox.run_id"],
        snapshots[4]["sandbox.run_id"]
    );
}

/// Snapshot path: after exec returns, the relay tap should have
/// flushed the session's stdout into `exec.log`, and `read_logs`
/// should surface it with `source = Stdout` and a real `session_id`.
#[msb_test]
async fn logs_captures_exec_stdout_from_running_sandbox() {
    let name = "log-stream-e2e-snapshot";
    let marker = "log-e2e-snapshot-marker-9f3a";

    let sandbox = Sandbox::builder(name)
        .image(ALPINE)
        .cpus(1)
        .memory(512)
        .replace()
        .create()
        .await
        .expect("create sandbox");

    sandbox
        .exec("sh", ["-c", &format!("echo {marker}")])
        .await
        .expect("exec");

    let entries = sandbox
        .logs(&LogOptions::default())
        .await
        .expect("read logs");

    #[cfg(all(unix, feature = "local"))]
    let log_directory = std::fs::metadata(log_dir_for(name));

    stop_and_remove(name).await;

    #[cfg(all(unix, feature = "local"))]
    assert_eq!(log_directory.unwrap().permissions().mode() & 0o777, 0o700);

    let matched: Vec<_> = entries.iter().filter(|e| contains(e, marker)).collect();
    assert!(
        !matched.is_empty(),
        "expected marker {marker:?} in snapshot logs; saw {} entries",
        entries.len(),
    );
    let entry = matched[0];
    assert_eq!(
        entry.source,
        LogSource::Stdout,
        "marker came in on the wrong source: {:?}",
        entry.source,
    );
    assert!(
        entry.session_id.is_some(),
        "exec-captured entry should carry a session id; got None",
    );
}

/// Follow path: open the stream first, then exec. The follower
/// must wake on the new write (via filesystem notify) and yield
/// the marker entry within a short timeout.
#[msb_test]
async fn log_stream_follow_catches_live_writes() {
    let name = "log-stream-e2e-follow";
    let marker = "log-e2e-follow-marker-7a4b";

    let sandbox = Sandbox::builder(name)
        .image(ALPINE)
        .cpus(1)
        .memory(512)
        .replace()
        .create()
        .await
        .expect("create sandbox");

    // Start the stream at "now" so the boot-lifecycle entries are
    // skipped and the only matching entry should be from the exec
    // we run below.
    let cutoff = chrono::Utc::now();
    let stream = sandbox
        .log_stream(&LogStreamOptions {
            sources: Vec::new(),
            start: LogStreamStart::Since(cutoff),
            until: None,
            follow: true,
        })
        .await
        .expect("open log stream");

    sandbox
        .exec("sh", ["-c", &format!("echo {marker}")])
        .await
        .expect("exec");

    let found = tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = std::pin::pin!(stream);
        while let Some(item) = stream.next().await {
            let entry = item.expect("stream item");
            if contains(&entry, marker) {
                return entry;
            }
        }
        panic!("stream ended without ever seeing marker {marker:?}");
    })
    .await
    .expect("marker arrived within timeout");

    stop_and_remove(name).await;

    assert_eq!(found.source, LogSource::Stdout);
}

/// Cursor resume: run exec A, capture its cursor from a snapshot,
/// run exec B, then open a fresh stream from that cursor. The
/// resumed stream must see B but not replay A.
#[msb_test]
async fn log_stream_resume_from_cursor_excludes_replayed_entries() {
    let name = "log-stream-e2e-resume";
    let marker_a = "log-e2e-resume-marker-A-3f9d";
    let marker_b = "log-e2e-resume-marker-B-8c2e";

    let sandbox = Sandbox::builder(name)
        .image(ALPINE)
        .cpus(1)
        .memory(512)
        .replace()
        .create()
        .await
        .expect("create sandbox");

    sandbox
        .exec("sh", ["-c", &format!("echo {marker_a}")])
        .await
        .expect("exec A");

    let snapshot = sandbox
        .logs(&LogOptions::default())
        .await
        .expect("snapshot after exec A");
    let cursor_at_a = snapshot
        .iter()
        .rev()
        .find(|e| contains(e, marker_a))
        .expect("snapshot contained marker A")
        .cursor
        .clone();

    sandbox
        .exec("sh", ["-c", &format!("echo {marker_b}")])
        .await
        .expect("exec B");

    let resumed: Vec<_> = sandbox
        .log_stream(&LogStreamOptions {
            sources: Vec::new(),
            start: LogStreamStart::From(cursor_at_a),
            until: None,
            follow: false,
        })
        .await
        .expect("open resumed stream")
        .try_collect()
        .await
        .expect("drain resumed stream");

    stop_and_remove(name).await;

    let saw_a = resumed.iter().any(|e| contains(e, marker_a));
    let saw_b = resumed.iter().any(|e| contains(e, marker_b));
    assert!(
        saw_b,
        "resumed stream missing marker B (saw {} entries)",
        resumed.len()
    );
    assert!(
        !saw_a,
        "resumed stream replayed marker A from before the cursor"
    );
}

fn contains(entry: &microsandbox::logs::LogEntry, needle: &str) -> bool {
    std::str::from_utf8(&entry.data)
        .map(|s| s.contains(needle))
        .unwrap_or(false)
}
