//! Integration test for issue #705: graceful stop must flush guest
//! writes before the VMM exits.
//!
//! Pre-fix, `SandboxRecord::stop` either sent SIGTERM directly to the
//! VMM PID or rode the relay `core.shutdown` path that triggered
//! `exit_handle.trigger()` host-side before agentd had a chance to
//! `sync()` + power off the guest. Either path raced the block-backed
//! upper-ext4 flush and could drop the user's writes.
//!
//! Post-fix, `stop()` sends `core.shutdown` over the agent relay only,
//! the host waits for the VM to exit on its own, and agentd does
//! `libc::sync()` + `reboot(RB_POWER_OFF)` (or signals the handoff
//! init). This test asserts that a marker file written before stop
//! survives the subsequent start, with no explicit `sync` from
//! userland.
//!
//! Requires KVM (or libkrun on macOS); skipped under plain
//! `cargo test`. Run via:
//!
//!     cargo nextest run -p microsandbox --test integration --run-ignored=only stop_flush::

use std::time::Duration;

use microsandbox::{Sandbox, sandbox::SandboxStatus};
use microsandbox_protocol::AGENT_RELAY_MAX_CLIENTS;
use test_utils::msb_test;

const IMAGE: &str = "ghcr.io/superradcompany/ci/alpine";
const MARKER_PATH: &str = "/root/test-marker";
const MARKER_VALUE: &str = "hello-705";

async fn cleanup(name: &str) {
    if let Ok(h) = Sandbox::get(name).await {
        let _ = h.kill().await;
        let _ = h.destroy().await;
    }
}

/// Mirror of the bash repro in superradcompany/microsandbox#705: write
/// a marker, graceful stop (no explicit `sync` in userland), restart,
/// read the marker back. A regression in the stop/flush ordering
/// surfaces here as an empty or missing marker file.
#[msb_test]
async fn graceful_stop_flushes_writes_to_rootfs() {
    let name = "stop-flush-705";
    cleanup(name).await;

    let sb = Sandbox::builder(name)
        .image(IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .create()
        .await
        .expect("first create");

    let write = sb
        .exec(
            "sh",
            ["-c", &format!("printf '{MARKER_VALUE}' > {MARKER_PATH}")],
        )
        .await
        .expect("exec: write marker");
    assert!(
        write.status().success,
        "marker write failed: stdout=`{}` stderr=`{}`",
        write.stdout().unwrap_or_default(),
        write.stderr().unwrap_or_default()
    );

    // Detach so the next stop goes through the same SandboxRecord path
    // as `msb stop` rather than the in-process owner drop path.
    sb.detach().await.expect("detach sandbox");

    let handle = Sandbox::get(name).await.expect("get handle");
    handle.stop().await.expect("graceful stop");

    let restarted = Sandbox::start(name).await.expect("start after stop");

    let read = restarted
        .exec("cat", [MARKER_PATH])
        .await
        .expect("exec: read marker");
    let stdout = read.stdout().unwrap_or_default();

    let _ = restarted.stop().await;
    cleanup(name).await;

    assert!(
        read.status().success,
        "cat exited non-zero — marker file likely missing: stdout=`{stdout}` stderr=`{}`",
        read.stderr().unwrap_or_default()
    );
    assert_eq!(
        stdout.trim(),
        MARKER_VALUE,
        "marker content did not survive graceful stop"
    );
}

/// Graceful stop must still succeed even when all 128 agent relay client slots
/// are occupied.
#[msb_test]
async fn graceful_stop_succeeds_when_agent_relay_is_full() {
    let name = "stop-relay-full-2434";
    cleanup(name).await;

    let creator = Sandbox::builder(name)
        .image(IMAGE)
        .cpus(1)
        .memory(256)
        .replace()
        .create_detached()
        .await
        .expect("create detached sandbox");

    let mut held = Vec::new();
    let mut saturation_err = None;
    for _ in 0..200 {
        match Sandbox::get_running(name).await {
            Ok(sb) => held.push(sb),
            Err(err) => {
                saturation_err = Some(err);
                break;
            }
        }
    }

    let saturation_err = saturation_err.unwrap_or_else(|| {
        panic!(
            "expected agent relay to saturate at AGENT_RELAY_MAX_CLIENTS (held {})",
            held.len()
        )
    });
    assert!(
        saturation_err.to_string().contains("early eof"),
        "expected relay capacity exhaustion handshake error, got: {saturation_err}"
    );
    assert!(
        held.len() >= AGENT_RELAY_MAX_CLIENTS as usize - 1,
        "expected creator + {} receivers to fill {} relay slots, got {}",
        AGENT_RELAY_MAX_CLIENTS - 1,
        AGENT_RELAY_MAX_CLIENTS,
        held.len()
    );

    // A separate handle with no existing relay connection must still be able
    // to gracefully stop the sandbox while all relay slots are held.
    let stopper = Sandbox::get(name).await.expect("get handle for stop");
    let stop_result = stopper.stop_with_timeout(Duration::from_secs(30)).await;
    let observed_status = match Sandbox::get(name).await {
        Ok(s) => s.status().await.ok(),
        Err(_) => None,
    };

    drop(held);
    drop(creator);
    cleanup(name).await;

    stop_result.expect("graceful stop should succeed even while agent relay is full");
    assert_eq!(
        observed_status,
        Some(SandboxStatus::Stopped),
        "sandbox should be stopped after graceful stop"
    );
}
