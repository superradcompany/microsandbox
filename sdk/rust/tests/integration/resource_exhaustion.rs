//! Guest resource exhaustion must leave another microVM responsive.

use std::{panic::AssertUnwindSafe, time::Duration};

use futures::FutureExt;
use microsandbox::{ExecEvent, ExecHandle, ExecOutput, Sandbox, sandbox::RlimitResource};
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
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        sandbox.exec_with("true", |e| e.timeout(Duration::from_secs(15))),
    )
    .await
    .expect("neighbor probe deadline")
    .expect("neighbor sandbox execution");
    assert_eq!(
        output.status().code,
        0,
        "neighbor sandbox stopped responding"
    );
}

/// Probe while resources are held, then keep probing until the stress command exits.
async fn collect_with_neighbor_probes(
    handle: &mut ExecHandle,
    neighbor: &Sandbox,
    phase: &str,
) -> (ExecOutput, u32) {
    tokio::time::timeout(DEADLINE, async {
        let marker = format!("stress-ready {phase} pid=");
        let pid = async {
            let mut stdout = String::new();
            let mut stderr = String::new();
            loop {
                match handle.recv().await {
                    Some(ExecEvent::Stdout(bytes)) => {
                        stdout.push_str(&String::from_utf8_lossy(&bytes));
                        if let Some((completed, _)) = stdout.rsplit_once('\n')
                            && let Some(pid) =
                                completed.lines().find_map(|line| line.strip_prefix(&marker))
                        {
                            break pid.parse::<u32>().expect("numeric stress PID");
                        }
                    }
                    Some(ExecEvent::Stderr(bytes)) => {
                        stderr.push_str(&String::from_utf8_lossy(&bytes));
                    }
                    Some(ExecEvent::Started { .. }) => {}
                    event => {
                        panic!(
                            "{phase} ended before holding stress resources: {event:?}; stdout={stdout} stderr={stderr}"
                        )
                    }
                }
            }
        }
        .await;

        // The fixture retains allocations/live children until this probe succeeds.
        assert_responsive(neighbor).await;
        handle
            .take_stdin()
            .expect("stress acknowledgement pipe")
            .write(b"neighbor-responsive\n".to_vec())
            .await
            .expect("release stress fixture");

        let collect = handle.collect();
        tokio::pin!(collect);
        let probes = async {
            loop {
                assert_responsive(neighbor).await;
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        };
        tokio::select! {
            output = &mut collect => (output.expect("bounded stress output"), pid),
            () = probes => unreachable!("neighbor probe loop does not finish"),
        }
    })
    .await
    .expect("stress collection deadline")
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
        // Allow libkrun's extra x86 low-memory/kernel mappings, as in cli_live::live_resize.
        let limits = stressed
            .shell("set -ex; python3 -c 'import os; cpus = os.cpu_count(); print(f\"guest cpus={cpus}\", flush=True); assert cpus == 1, cpus'; awk '/^MemTotal:/ {print; found=1; if ($2 >= 614400) exit 1} END {if (!found) exit 1}' /proc/meminfo; dmesg -c >/dev/null")
            .await
            .expect("guest resource limits");
        assert_eq!(
            limits.status().code,
            0,
            "guest CPU/memory limits or dmesg: stdout={} stderr={}",
            limits.stdout().unwrap_or_default(),
            limits.stderr().unwrap_or_default()
        );

        // A surviving shell converts the allocator's SIGKILL into exit status 137.
        let memory_command = format!("python3 {PROBE_PATH} memory; rc=$?; printf 'memory-status=%s\\n' \"$rc\"; exit \"$rc\"");
        let mut memory = stressed
            .exec_stream_with("sh", |e| {
                e.args(["-c", &memory_command]).stdin_pipe().timeout(DEADLINE)
            })
            .await
            .expect("start bounded memory exhaustion");
        let (memory, pid) = collect_with_neighbor_probes(&mut memory, &neighbor, "memory").await;
        let stdout = memory.stdout().expect("memory output");
        if memory.status().code == 42 {
            assert!(stdout.contains("allocation-failed MemoryError"), "{stdout}");
        } else {
            assert_eq!(memory.status().code, 137, "{stdout}");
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
        let mut flood = stressed
            .exec_stream_with("python3", |e| {
                e.args([PROBE_PATH, "fork"])
                    .user("65534:65534")
                    .rlimit(RlimitResource::Nproc, 64)
                    .stdin_pipe()
                    .timeout(DEADLINE)
            })
            .await
            .expect("start bounded process flood");
        let (flood, _) = collect_with_neighbor_probes(&mut flood, &neighbor, "fork").await;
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
