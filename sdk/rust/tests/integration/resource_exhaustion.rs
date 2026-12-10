//! Guest resource exhaustion must leave another microVM responsive.

use std::{panic::AssertUnwindSafe, time::Duration};

use futures::FutureExt;
use microsandbox::{Sandbox, sandbox::RlimitResource};
use test_utils::msb_test;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const IMAGE: &str = "ghcr.io/superradcompany/ci/python:3.12-alpine";
const PROBE_PATH: &str = "/tmp/resource_exhaustion.py";
const PROBE: &str = include_str!("../fixtures/resource_exhaustion.py");
const DEADLINE: Duration = Duration::from_secs(100);

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn create(name: &str, memory: u32) -> Sandbox {
    Sandbox::builder(name)
        .image(IMAGE)
        .cpus(1)
        .memory(memory)
        .user("0")
        .replace()
        .max_duration(Duration::from_secs(300))
        .create()
        .await
        .expect("create capped sandbox")
}

async fn assert_responsive(sandbox: &Sandbox) {
    let output = sandbox
        .exec_with("true", |e| e.timeout(Duration::from_secs(15)))
        .await
        .expect("neighbor sandbox execution");
    assert_eq!(
        output.status().code,
        0,
        "neighbor sandbox stopped responding"
    );
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

/// A preferred OOM victim and an unprivileged process flood stay in their capped VM.
#[msb_test]
async fn memory_exhaustion_and_process_flood_leave_neighbor_responsive() {
    let neighbor_name = "tdr-resource-neighbor";
    let stressed_name = "tdr-resource-exhaustion";
    let neighbor = create(neighbor_name, 256).await;
    let stressed = create(stressed_name, 512).await;

    let result = AssertUnwindSafe(async {
        assert_responsive(&neighbor).await;
        stressed.fs().write(PROBE_PATH, PROBE).await.unwrap();
        let limits = stressed
            .shell("set -e; python3 -c 'import os; assert os.cpu_count() == 1'; awk '/^MemTotal:/ {if ($2 >= 524288) exit 1}' /proc/meminfo; dmesg -c >/dev/null")
            .await
            .expect("guest resource limits");
        assert_eq!(limits.status().code, 0, "guest CPU/memory limits or dmesg");

        // A surviving shell converts the allocator's SIGKILL into exit status 137.
        let memory_command = format!("python3 {PROBE_PATH} memory; rc=$?; printf 'memory-status=%s\\n' \"$rc\"; exit \"$rc\"");
        let memory = stressed
            .exec_with("sh", |e| e.args(["-c", &memory_command]).timeout(DEADLINE))
            .await
            .expect("bounded memory exhaustion");
        let stdout = memory.stdout().expect("memory output");
        if memory.status().code == 42 {
            assert!(stdout.contains("allocation-failed MemoryError"), "{stdout}");
        } else {
            assert_eq!(memory.status().code, 137, "{stdout}");
            let pid = stdout
                .lines()
                .find_map(|line| line.strip_prefix("stress-ready memory pid="))
                .expect("allocator PID")
                .parse::<u32>()
                .expect("numeric allocator PID");
            let dmesg = stressed.shell("dmesg").await.expect("guest OOM log");
            assert_eq!(dmesg.status().code, 0);
            let log = dmesg.stdout().expect("OOM log output");
            assert!(
                log.lines().any(|line| line.contains(&format!("Out of memory: Killed process {pid} ")) && line.contains("oom_score_adj:1000")),
                "guest OOM killer did not identify allocator {pid}: {log}"
            );
        }
        assert_responsive(&neighbor).await;

        // RLIMIT_NPROC applies to a non-root guest UID; CPU/RAM caps bound guest root.
        let flood = stressed
            .exec_with("python3", |e| {
                e.args([PROBE_PATH, "fork"])
                    .user("65534:65534")
                    .rlimit(RlimitResource::Nproc, 64)
                    .timeout(DEADLINE)
            })
            .await
            .expect("bounded process flood");
        assert_eq!(flood.status().code, 42, "{}", flood.stderr().unwrap_or_default());
        assert_eq!(flood.stdout().unwrap().trim(), "fork-failure errno=11");
        assert_responsive(&neighbor).await;
    })
    .catch_unwind()
    .await;

    let stressed_stop = stressed.stop().await;
    let neighbor_stop = neighbor.stop().await;
    drop((stressed, neighbor));
    let stressed_remove = Sandbox::remove(stressed_name).await;
    let neighbor_remove = Sandbox::remove(neighbor_name).await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    stressed_stop.expect("stop stressed sandbox");
    neighbor_stop.expect("stop neighbor sandbox");
    stressed_remove.expect("remove stressed sandbox");
    neighbor_remove.expect("remove neighbor sandbox");
}
