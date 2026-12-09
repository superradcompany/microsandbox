//! End-to-end Phase 2 integration test:
//!
//! Runs the real Rust `AgentRelay` + `AgentConsoleStreamBridge` +
//! `UnkernelBackend::translate()` against the live `unkernel` Node worker
//! (`scripts/smoke/unkernel/runner.mjs`), proving:
//!
//! 1. `AgentRelay` bootstraps static `aarch64` `agentd` over `AF_VSOCK` bridged
//!    through a local Unix stream into `ConsoleSharedState`.
//! 2. `9P2000.L` host shares mount `/.msb` (`msb_runtime`, including host
//!    scripts on `$PATH` and guest-written `heartbeat.json`), a host directory
//!    mount (`/workspace`, read+write), and an isolated single-file mount
//!    (`/etc/app.toml`).
//! 3. Standard Rust `microsandbox_agent_client::AgentClient` connects over
//!    `agent.sock` and executes commands + clean shutdown.
//!
//! Run explicitly with:
//! `cargo test -p microsandbox-runtime --features runner --test unkernel_relay -- --ignored --nocapture`

#![cfg(all(unix, feature = "runner"))]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use microsandbox_agent_client::OptimizedAgentClient as AgentClient;
use microsandbox_protocol::bootstrap::{
    BootstrapBlockRoot, BootstrapBlockRootUpper, BootstrapDirMount, BootstrapFileMount,
    BootstrapMountFlags, GuestBootstrap,
};
use microsandbox_protocol::codec;
use microsandbox_protocol::core::Ping;
use microsandbox_protocol::exec::{ExecExited, ExecRequest, ExecStderr, ExecStdout};
use microsandbox_protocol::message::{Message, MessageType};
use microsandbox_runtime::backend::{UnkernelBackend, UnkernelHostEndpoints, VmBackendKind};
use microsandbox_runtime::console::{AgentConsoleStreamBridge, ConsoleSharedState};
use microsandbox_runtime::launch::FileMountConfig;
use microsandbox_runtime::relay::AgentRelay;
use microsandbox_runtime::vm::{AgentTransportProfile, Config, VmConfig};
use microsandbox_types::{CpuPlacement, GuestClockPolicy, TransparentHugePagePolicy};

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn fetch_alpine_erofs(smoke_dir: &Path) -> PathBuf {
    if let Ok(explicit) = std::env::var("MSB_UNKERNEL_ALPINE_EROFS")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }

    let output = Command::new("node")
        .current_dir(smoke_dir)
        .args([
            "--input-type=module",
            "-e",
            "import { fetchDistro } from 'unkernel'; console.log(await fetchDistro('alpine'));",
        ])
        .output()
        .expect("invoke node to fetch Alpine EROFS distro");
    assert!(
        output.status.success(),
        "fetchDistro('alpine') failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    PathBuf::from(String::from_utf8(output.stdout).unwrap().trim())
}

async fn run_exec(client: &AgentClient, cmd: &str, args: &[&str]) -> (String, String, i32) {
    let req = ExecRequest {
        cmd: cmd.to_owned(),
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        env: vec![],
        cwd: None,
        user: None,
        tty: false,
        rows: 24,
        cols: 80,
        rlimits: vec![],
        replace_default_env: false,
    };

    let (_id, mut rx) = client
        .stream(MessageType::ExecRequest, &req)
        .await
        .expect("open exec stream");

    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut exit_code = -1;

    while let Some(msg) = rx.recv().await {
        match msg.t {
            MessageType::ExecStdout => {
                let chunk: ExecStdout = msg.payload().unwrap();
                stdout.push_str(&String::from_utf8_lossy(&chunk.data));
            }
            MessageType::ExecStderr => {
                let chunk: ExecStderr = msg.payload().unwrap();
                stderr.push_str(&String::from_utf8_lossy(&chunk.data));
            }
            MessageType::ExecExited => {
                let exited: ExecExited = msg.payload().unwrap();
                exit_code = exited.code;
                break;
            }
            MessageType::ExecFailed => {
                panic!("exec failed: {:?}", msg);
            }
            _ => {}
        }
    }

    (stdout, stderr, exit_code)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Node >= 24 and scripts/smoke/unkernel dependencies"]
async fn unkernel_boots_through_agent_relay_with_9p_host_mounts() {
    let root = repo_root();
    let smoke_dir = root.join("scripts/smoke/unkernel");
    let runner_script = smoke_dir.join("runner.mjs");
    assert!(
        runner_script.is_file(),
        "missing runner script at {}",
        runner_script.display()
    );

    let alpine_erofs = fetch_alpine_erofs(&smoke_dir);
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();

    // Prepare protected runtime guest-state dir (exported as /.msb), a user
    // directory share, and an isolated single-file share.
    let guest_dir = base.join("guest-state");
    let scripts_dir = guest_dir.join("scripts");
    fs::create_dir_all(&scripts_dir).unwrap();
    let script_path = scripts_dir.join("greet.sh");
    fs::write(&script_path, "#!/bin/sh\necho hello-from-msb-scripts\n").unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let work_dir = base.join("work");
    fs::create_dir_all(&work_dir).unwrap();
    fs::write(work_dir.join("from-host.txt"), "host-data-123\n").unwrap();

    let cfg_file = base.join("app.toml");
    fs::write(&cfg_file, "mode = \"unkernel\"\n").unwrap();

    let agent_sock = base.join("agent.sock");
    let control_sock = base.join("control.sock");
    let agentd_bin = UnkernelBackend::resolve_agentd_bin(base).expect("resolve aarch64 agentd");

    let lock_file = fs::File::create(base.join("lifecycle.lock")).unwrap();
    let config = Config {
        backend: VmBackendKind::Unkernel,
        retention_source: None,
        agent_transport: AgentTransportProfile::Combined,
        sandbox_name: "unkernel-relay-test".into(),
        sandbox_id: 1,
        log_level: None,
        sandbox_db_path: base.join("sandbox.db"),
        sandbox_db_connect_timeout_secs: 5,
        log_dir: base.join("logs"),
        runtime_dir: base.join("runtime"),
        sandboxes_dir: base.to_path_buf(),
        run_dir: base.to_path_buf(),
        lifecycle_guard: microsandbox_runtime::ipc::SandboxLifecycleGuard::from_inherited_file(
            lock_file,
        ),
        cpu_lease_dir: base.join("cpu"),
        writeback_lease_dir: base.join("wb"),
        block_writeback_pool_bytes: None,
        agent_sock_path: agent_sock.clone(),
        startup_command: None,
        startup_fd: None,
        parent_watchdog: None,
        forward_output: false,
        idle_timeout_secs: None,
        max_duration_secs: None,
        metrics_sample_interval_ms: None,
        metrics_slot: None,
        vm: VmConfig {
            libkrunfw_path: PathBuf::new(),
            thp: TransparentHugePagePolicy::default(),
            nested_virt: false,
            guest_clock: GuestClockPolicy::default(),
            memory_cache_dir: None,
            vcpus: 1,
            memory_mib: 256,
            max_cpus: 1,
            max_memory_mib: 256,
            cpu_placement: CpuPlacement::default(),
            placement_profile_name: None,
            placement_profile: None,
            fs_state_limit_bytes: None,
            block_writeback_limit_bytes: None,
            rootfs_path: None,
            rootfs_follow_root_symlinks: false,
            rootfs_disk: Some(alpine_erofs),
            rootfs_disk_format: Some("raw".into()),
            rootfs_disk_readonly: true,
            rootfs_disk_spec: None,
            rootfs_disk_runtime_owned: false,
            rootfs_vmdk: None,
            rootfs_upper: None,
            rootfs_upper_spec: None,
            mounts: vec![format!("work:{}", work_dir.display())],
            owned_volumes: vec![],
            file_mounts: vec![FileMountConfig {
                mount: format!("cfg0:{}:ro", cfg_file.display()),
                filename: "app.toml".into(),
            }],
            disks: vec![],
            vsock: vec![],
            backends: vec![],
            init_path: None,
            bootstrap: GuestBootstrap {
                block_root: Some(BootstrapBlockRoot::OciErofs {
                    lower: "/dev/vda".into(),
                    upper: BootstrapBlockRootUpper::Tmpfs { size_mib: Some(64) },
                }),
                dir_mounts: vec![BootstrapDirMount {
                    tag: "work".into(),
                    guest_path: "/workspace".into(),
                    flags: BootstrapMountFlags::default(),
                }],
                file_mounts: vec![BootstrapFileMount {
                    tag: "cfg0".into(),
                    filename: "app.toml".into(),
                    guest_path: "/etc/app.toml".into(),
                    flags: BootstrapMountFlags {
                        readonly: true,
                        ..BootstrapMountFlags::default()
                    },
                }],
                hostname: Some("msb-relay-unkernel".into()),
                ..GuestBootstrap::default()
            },
            exec_path: None,
            exec_args: vec![],
            #[cfg(feature = "net")]
            network: microsandbox_network::ResolvedNetworkConfig::default(),
            #[cfg(feature = "net")]
            deployment_profile: microsandbox_types::DeploymentProfile::default(),
            #[cfg(feature = "net")]
            multi_tenant: microsandbox_network::config::MultiTenantConfig::default(),
            #[cfg(feature = "net")]
            sandbox_slot: 0,
            checkpoint_restore: None,
        },
    };

    let plan = UnkernelBackend::new()
        .translate(
            &config,
            &UnkernelHostEndpoints {
                guest_dir: guest_dir.clone(),
                agentd_bin,
                control_sock: control_sock.clone(),
                bulk_sock: None,
                net: None,
            },
        )
        .expect("translate LaunchConfig to UnkernelLaunchPlan");

    let spec_path = base.join("launch-spec.json");
    fs::write(&spec_path, serde_json::to_vec_pretty(&plan.spec).unwrap()).unwrap();

    // Start AgentRelay on agent.sock and bridge control.sock into ConsoleSharedState.
    let shared = Arc::new(ConsoleSharedState::new());
    let relay = AgentRelay::new_with_bulk(&agent_sock, Arc::clone(&shared), None)
        .await
        .expect("bind AgentRelay");

    let mut bootstrap_frame = Vec::new();
    let bootstrap_msg = Message::with_payload(MessageType::Bootstrap, 0, &plan.bootstrap).unwrap();
    codec::encode_to_buf(&bootstrap_msg, &mut bootstrap_frame).unwrap();
    shared.rx_ring.push(bootstrap_frame).unwrap();
    shared.rx_wake.wake();

    let control_listener = tokio::net::UnixListener::bind(&control_sock).unwrap();
    let _bridge = AgentConsoleStreamBridge::spawn(control_listener, Arc::clone(&shared));

    // Spawn the unkernel Node worker.
    let mut worker = Command::new("node")
        .arg(&runner_script)
        .arg(&spec_path)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn unkernel worker");

    // Drive AgentRelay wait_ready + run loop in background.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (drain_tx, _drain_rx) = tokio::sync::mpsc::channel(1);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

    let relay_task = tokio::spawn(async move {
        let ready = tokio::task::spawn_blocking(move || {
            let mut relay = relay;
            relay.wait_ready()?;
            Ok::<_, microsandbox_runtime::RuntimeError>(relay)
        })
        .await
        .unwrap();

        match ready {
            Ok(relay) => {
                let _ = ready_tx.send(Ok(()));
                let _ = relay.run(shutdown_rx, drain_tx).await;
            }
            Err(err) => {
                let _ = ready_tx.send(Err(err));
            }
        }
    });

    tokio::time::timeout(Duration::from_secs(30), ready_rx)
        .await
        .expect("timed out waiting for AgentRelay ready")
        .unwrap()
        .expect("AgentRelay wait_ready failed");

    // Connect standard Rust AgentClient to AgentRelay's agent.sock!
    let client = AgentClient::connect(&agent_sock)
        .await
        .expect("AgentClient connect to AgentRelay");

    // 1. Ping over AgentRelay.
    let pong = client
        .request(MessageType::Ping, &Ping {})
        .await
        .expect("ping over AgentRelay");
    assert_eq!(pong.t, MessageType::Pong);

    // 2. Verify /.msb/scripts (9p), /workspace (9p rw), and /etc/app.toml (9p single-file ro).
    let (stdout, stderr, code) = run_exec(
        &client,
        "/bin/sh",
        &[
            "-c",
            "set -e; \
             greet.sh; \
             cat /workspace/from-host.txt; \
             echo guest-reply-456 > /workspace/from-guest.txt; \
             cat /etc/app.toml; \
             hostname",
        ],
    )
    .await;
    assert_eq!(code, 0, "exec failed (stderr={stderr})");
    assert!(stdout.contains("hello-from-msb-scripts"), "stdout={stdout}");
    assert!(stdout.contains("host-data-123"), "stdout={stdout}");
    assert!(stdout.contains("mode = \"unkernel\""), "stdout={stdout}");
    assert!(stdout.contains("msb-relay-unkernel"), "stdout={stdout}");

    // 3. Verify guest write through 9p reached the host filesystem immediately.
    let from_guest = fs::read_to_string(work_dir.join("from-guest.txt")).unwrap();
    assert_eq!(from_guest, "guest-reply-456\n");

    // 4. Verify agentd wrote heartbeat.json back through the 9p /.msb share.
    let heartbeat_path = guest_dir.join("heartbeat.json");
    let mut heartbeat_found = false;
    for _ in 0..30 {
        if heartbeat_path.is_file() {
            heartbeat_found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        heartbeat_found,
        "expected agentd to write /.msb/heartbeat.json over 9p"
    );

    // 5. Clean shutdown through AgentRelay.
    let _ = client
        .stream(MessageType::Shutdown, &serde_json::json!({}))
        .await;
    let status = tokio::task::spawn_blocking(move || worker.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "unkernel worker exited with {status}");

    let _ = shutdown_tx.send(true);
    shared.close();
    relay_task.abort();
}

#[cfg(feature = "net")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Node >= 24 and scripts/smoke/unkernel dependencies"]
async fn unkernel_routes_guest_network_through_smoltcp_network() {
    use microsandbox_network::config::{MultiTenantConfig, NetworkConfig, ResolvedNetworkConfig};
    use microsandbox_network::network::SmoltcpNetwork;
    use microsandbox_network::policy::NetworkPolicy;
    use microsandbox_runtime::backend::{NetFrameStreamBridge, UnkernelNetSpec};
    use microsandbox_types::DeploymentProfile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let root = repo_root();
    let smoke_dir = root.join("scripts/smoke/unkernel");
    let runner_script = smoke_dir.join("runner.mjs");
    let alpine_erofs = fetch_alpine_erofs(&smoke_dir);
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();

    // 1. Start a local host HTTP server on 127.0.0.1:0 reachable from the guest
    //    via `host.microsandbox.internal` through Microsandbox's SmoltcpNetwork.
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let http_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((mut stream, _)) = http_listener.accept().await {
            let _ = stream.read(&mut buf).await;
            let body = "hello-through-smoltcp-from-unkernel\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    // 2. Initialize Microsandbox's real SmoltcpNetwork and bridge it to net.sock.
    let mut net_cfg = NetworkConfig {
        enabled: true,
        policy: NetworkPolicy::allow_all(),
        ..NetworkConfig::default()
    };
    net_cfg.tls.enabled = false;
    let resolved_net = ResolvedNetworkConfig::new(net_cfg, None);

    let mut network = SmoltcpNetwork::new(
        resolved_net.clone(),
        1,
        DeploymentProfile::SingleTenant,
        &MultiTenantConfig::default(),
    )
    .expect("create SmoltcpNetwork");
    network
        .start(tokio::runtime::Handle::current())
        .expect("start SmoltcpNetwork");

    let guest_mac = network.guest_mac();
    let mut guest_net = network.guest_bootstrap_network();
    let guest_ipv4 = guest_net
        .ipv4
        .as_ref()
        .expect("host must have IPv4 route for SmoltcpNetwork test")
        .address;
    // unkernel builds Linux without CONFIG_IPV6.
    guest_net.ipv6 = None;
    let host_alias = network.guest_host_alias().to_string();

    let net_sock = base.join("net.sock");
    let net_listener = tokio::net::UnixListener::bind(&net_sock).unwrap();
    let _net_bridge = NetFrameStreamBridge::spawn(net_listener, network.take_backend())
        .expect("spawn NetFrameStreamBridge");

    // 3. Translate LaunchConfig with UnkernelNetSpec + SmoltcpNetwork bootstrap.
    let guest_dir = base.join("guest-state");
    fs::create_dir_all(&guest_dir).unwrap();
    let agent_sock = base.join("agent.sock");
    let control_sock = base.join("control.sock");
    let agentd_bin = UnkernelBackend::resolve_agentd_bin(base).expect("resolve aarch64 agentd");

    let lock_file = fs::File::create(base.join("lifecycle.lock")).unwrap();
    let config = Config {
        backend: VmBackendKind::Unkernel,
        retention_source: None,
        agent_transport: AgentTransportProfile::Combined,
        sandbox_name: "unkernel-net-test".into(),
        sandbox_id: 2,
        log_level: None,
        sandbox_db_path: base.join("sandbox.db"),
        sandbox_db_connect_timeout_secs: 5,
        log_dir: base.join("logs"),
        runtime_dir: base.join("runtime"),
        sandboxes_dir: base.to_path_buf(),
        run_dir: base.to_path_buf(),
        lifecycle_guard: microsandbox_runtime::ipc::SandboxLifecycleGuard::from_inherited_file(
            lock_file,
        ),
        cpu_lease_dir: base.join("cpu"),
        writeback_lease_dir: base.join("wb"),
        block_writeback_pool_bytes: None,
        agent_sock_path: agent_sock.clone(),
        startup_command: None,
        startup_fd: None,
        parent_watchdog: None,
        forward_output: false,
        idle_timeout_secs: None,
        max_duration_secs: None,
        metrics_sample_interval_ms: None,
        metrics_slot: None,
        vm: VmConfig {
            libkrunfw_path: PathBuf::new(),
            thp: TransparentHugePagePolicy::default(),
            nested_virt: false,
            guest_clock: GuestClockPolicy::default(),
            memory_cache_dir: None,
            vcpus: 1,
            memory_mib: 256,
            max_cpus: 1,
            max_memory_mib: 256,
            cpu_placement: CpuPlacement::default(),
            placement_profile_name: None,
            placement_profile: None,
            fs_state_limit_bytes: None,
            block_writeback_limit_bytes: None,
            rootfs_path: None,
            rootfs_follow_root_symlinks: false,
            rootfs_disk: Some(alpine_erofs),
            rootfs_disk_format: Some("raw".into()),
            rootfs_disk_readonly: true,
            rootfs_disk_spec: None,
            rootfs_disk_runtime_owned: false,
            rootfs_vmdk: None,
            rootfs_upper: None,
            rootfs_upper_spec: None,
            mounts: vec![],
            owned_volumes: vec![],
            file_mounts: vec![],
            disks: vec![],
            vsock: vec![],
            backends: vec![],
            init_path: None,
            bootstrap: GuestBootstrap {
                block_root: Some(BootstrapBlockRoot::OciErofs {
                    lower: "/dev/vda".into(),
                    upper: BootstrapBlockRootUpper::Tmpfs { size_mib: Some(64) },
                }),
                network: Some(guest_net),
                host_alias: Some(host_alias.clone()),
                hostname: Some("msb-net-unkernel".into()),
                ..GuestBootstrap::default()
            },
            exec_path: None,
            exec_args: vec![],
            network: resolved_net,
            deployment_profile: DeploymentProfile::SingleTenant,
            multi_tenant: MultiTenantConfig::default(),
            sandbox_slot: 1,
            checkpoint_restore: None,
        },
    };

    let plan = UnkernelBackend::new()
        .translate(
            &config,
            &UnkernelHostEndpoints {
                guest_dir: guest_dir.clone(),
                agentd_bin,
                control_sock: control_sock.clone(),
                bulk_sock: None,
                net: Some(UnkernelNetSpec {
                    mac: guest_mac,
                    net_sock,
                }),
            },
        )
        .expect("translate LaunchConfig with SmoltcpNetwork");

    let spec_path = base.join("launch-spec.json");
    fs::write(&spec_path, serde_json::to_vec_pretty(&plan.spec).unwrap()).unwrap();

    let shared = Arc::new(ConsoleSharedState::new());
    let relay = AgentRelay::new_with_bulk(&agent_sock, Arc::clone(&shared), None)
        .await
        .expect("bind AgentRelay");

    let mut bootstrap_frame = Vec::new();
    let bootstrap_msg = Message::with_payload(MessageType::Bootstrap, 0, &plan.bootstrap).unwrap();
    codec::encode_to_buf(&bootstrap_msg, &mut bootstrap_frame).unwrap();
    shared.rx_ring.push(bootstrap_frame).unwrap();
    shared.rx_wake.wake();

    let control_listener = tokio::net::UnixListener::bind(&control_sock).unwrap();
    let _bridge = AgentConsoleStreamBridge::spawn(control_listener, Arc::clone(&shared));

    let mut worker = Command::new("node")
        .arg(&runner_script)
        .arg(&spec_path)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn unkernel worker");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (drain_tx, _drain_rx) = tokio::sync::mpsc::channel(1);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

    let relay_task = tokio::spawn(async move {
        let ready = tokio::task::spawn_blocking(move || {
            let mut relay = relay;
            relay.wait_ready()?;
            Ok::<_, microsandbox_runtime::RuntimeError>(relay)
        })
        .await
        .unwrap();

        match ready {
            Ok(relay) => {
                let _ = ready_tx.send(Ok(()));
                let _ = relay.run(shutdown_rx, drain_tx).await;
            }
            Err(err) => {
                let _ = ready_tx.send(Err(err));
            }
        }
    });

    tokio::time::timeout(Duration::from_secs(30), ready_rx)
        .await
        .expect("timed out waiting for AgentRelay ready")
        .unwrap()
        .expect("AgentRelay wait_ready failed");

    let client = AgentClient::connect(&agent_sock)
        .await
        .expect("AgentClient connect");

    // 4. Verify eth0 has SmoltcpNetwork's assigned IPv4 and reaches our host
    //    TCP server over real L2 Ethernet frames -> NetFrameStreamBridge -> SmoltcpNetwork!
    let url = format!("http://{host_alias}:{http_port}/ping");
    let script =
        format!("ip addr show eth0; ip route; ping -c 1 -W 2 172.16.0.5; wget -T 3 -O- '{url}'");
    let (stdout, stderr, code) = run_exec(&client, "/bin/sh", &["-c", &script]).await;
    assert_eq!(
        code, 0,
        "network exec failed (stdout={stdout}\nstderr={stderr})"
    );
    assert!(
        stdout.contains(&guest_ipv4.to_string()),
        "expected eth0 to have {guest_ipv4}, got stdout={stdout}"
    );
    assert!(
        stdout.contains("hello-through-smoltcp-from-unkernel"),
        "expected HTTP body through SmoltcpNetwork, got stdout={stdout}"
    );

    // 5. Clean shutdown.
    let _ = client
        .stream(MessageType::Shutdown, &serde_json::json!({}))
        .await;
    let status = tokio::task::spawn_blocking(move || worker.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "unkernel worker exited with {status}");

    let _ = shutdown_tx.send(true);
    shared.close();
    relay_task.abort();
    http_task.abort();
}
