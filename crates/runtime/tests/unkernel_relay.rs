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
    let runner_script = std::env::var_os("MSB_UNKERNEL_RUNNER")
        .map(PathBuf::from)
        .unwrap_or_else(|| smoke_dir.join("runner.mjs"));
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
            init_path: Some("/sbin/guest-init".into()),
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
                worker_control_sock: None,
                restore_snapshot: None,
                kernel_log: None,
                dgram_bridge_sock: None,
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
             grep -qw 'init=/sbin/guest-init' /proc/cmdline; \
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
    let runner_script = std::env::var_os("MSB_UNKERNEL_RUNNER")
        .map(PathBuf::from)
        .unwrap_or_else(|| smoke_dir.join("runner.mjs"));
    let alpine_erofs = fetch_alpine_erofs(&smoke_dir);
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();

    // 1. Start local host IPv4 and IPv6 HTTP servers reachable from the guest
    //    via `host.microsandbox.internal` / gateway IPs through SmoltcpNetwork.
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

    let http6_listener = TcpListener::bind("[::1]:0").await.unwrap();
    let http6_port = http6_listener.local_addr().unwrap().port();
    let http6_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((mut stream, _)) = http6_listener.accept().await {
            let _ = stream.read(&mut buf).await;
            let body = "hello-ipv6-through-smoltcp-from-unkernel\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    // 2. Initialize Microsandbox's real SmoltcpNetwork (IPv4 + explicit IPv6) and bridge to net.sock.
    let mut net_cfg = NetworkConfig {
        enabled: true,
        policy: NetworkPolicy::allow_all(),
        ..NetworkConfig::default()
    };
    net_cfg.interface.ipv6_address = Some("fd42:6d73:62:1::2".parse().unwrap());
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
    let guest_net = network.guest_bootstrap_network();
    let guest_ipv4 = guest_net
        .ipv4
        .as_ref()
        .expect("host must have IPv4 route for SmoltcpNetwork test")
        .address;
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
                worker_control_sock: None,
                restore_snapshot: None,
                kernel_log: None,
                dgram_bridge_sock: None,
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

    // 4. Verify eth0 has SmoltcpNetwork's assigned IPv4 and IPv6 addresses and reaches
    //    both host TCPv4 and TCPv6 servers + ICMPv6 gateway over real L2 Ethernet frames!
    let url = format!("http://{host_alias}:{http_port}/ping");
    let url6 = format!("http://[fd42:6d73:62:1::1]:{http6_port}/ping");
    let script = format!(
        "set -e; ip addr show eth0; ip -6 route; ping -c 1 -W 2 172.16.0.5; wget -T 3 -O- '{url}'; ping -6 -c 1 -W 2 fd42:6d73:62:1::1; wget -T 3 -O- '{url6}'"
    );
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
        stdout.contains("fd42:6d73:62:1::2"),
        "expected eth0 to have fd42:6d73:62:1::2, got stdout={stdout}"
    );
    assert!(
        stdout.contains("hello-through-smoltcp-from-unkernel"),
        "expected IPv4 HTTP body through SmoltcpNetwork, got stdout={stdout}"
    );
    assert!(
        stdout.contains("hello-ipv6-through-smoltcp-from-unkernel"),
        "expected IPv6 HTTP body through SmoltcpNetwork, got stdout={stdout}"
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
    http6_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Node >= 24 and scripts/smoke/unkernel dependencies"]
async fn unkernel_supports_dual_port_bulk_lane_over_vsock() {
    let root = repo_root();
    let smoke_dir = root.join("scripts/smoke/unkernel");
    let runner_script = std::env::var_os("MSB_UNKERNEL_RUNNER")
        .map(PathBuf::from)
        .unwrap_or_else(|| smoke_dir.join("runner.mjs"));
    let alpine_erofs = fetch_alpine_erofs(&smoke_dir);
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();

    let guest_dir = base.join("guest-state");
    fs::create_dir_all(&guest_dir).unwrap();
    let agent_sock = base.join("agent.sock");
    let control_sock = base.join("control.sock");
    let bulk_sock = base.join("bulk.sock");
    let agentd_bin = UnkernelBackend::resolve_agentd_bin(base).expect("resolve aarch64 agentd");

    let lock_file = fs::File::create(base.join("lifecycle.lock")).unwrap();
    let config = Config {
        backend: VmBackendKind::Unkernel,
        retention_source: None,
        agent_transport: AgentTransportProfile::DualPortV1,
        sandbox_name: "unkernel-bulk-test".into(),
        sandbox_id: 3,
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
                hostname: Some("msb-bulk-unkernel".into()),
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
                bulk_sock: Some(bulk_sock.clone()),
                net: None,
                worker_control_sock: None,
                restore_snapshot: None,
                kernel_log: None,
                dgram_bridge_sock: None,
            },
        )
        .expect("translate DualPort LaunchConfig");
    assert!(plan.spec.bulk_port.is_some());

    let spec_path = base.join("launch-spec.json");
    fs::write(&spec_path, serde_json::to_vec_pretty(&plan.spec).unwrap()).unwrap();

    let shared = Arc::new(ConsoleSharedState::new());
    let bulk_shared = Arc::new(ConsoleSharedState::new());
    let relay = AgentRelay::new_with_bulk(
        &agent_sock,
        Arc::clone(&shared),
        Some(Arc::clone(&bulk_shared)),
    )
    .await
    .expect("bind DualPort AgentRelay");

    let mut bootstrap_frame = Vec::new();
    let bootstrap_msg = Message::with_payload(MessageType::Bootstrap, 0, &plan.bootstrap).unwrap();
    codec::encode_to_buf(&bootstrap_msg, &mut bootstrap_frame).unwrap();
    shared.rx_ring.push(bootstrap_frame).unwrap();
    shared.rx_wake.wake();

    let control_listener = tokio::net::UnixListener::bind(&control_sock).unwrap();
    let _control_bridge = AgentConsoleStreamBridge::spawn(control_listener, Arc::clone(&shared));
    let bulk_listener = tokio::net::UnixListener::bind(&bulk_sock).unwrap();
    let _bulk_bridge = AgentConsoleStreamBridge::spawn(bulk_listener, Arc::clone(&bulk_shared));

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
        .expect("timed out waiting for DualPort AgentRelay ready")
        .unwrap()
        .expect("DualPort AgentRelay wait_ready failed");

    let client = AgentClient::connect(&agent_sock)
        .await
        .expect("AgentClient connect");

    // Verify large payload round-trip through the dedicated dual-port bulk lane.
    let (stdout, stderr, code) = run_exec(
        &client,
        "/bin/sh",
        &[
            "-c",
            "dd if=/dev/zero bs=1024 count=128 2>/dev/null | wc -c",
        ],
    )
    .await;
    assert_eq!(code, 0, "bulk exec failed (stderr={stderr})");
    assert_eq!(stdout.trim(), "131072");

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
    bulk_shared.close();
    relay_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Node >= 24 and scripts/smoke/unkernel dependencies"]
async fn unkernel_checkpoints_via_worker_ipc_and_restores_through_agent_relay() {
    let root = repo_root();
    let smoke_dir = root.join("scripts/smoke/unkernel");
    let runner_script = std::env::var_os("MSB_UNKERNEL_RUNNER")
        .map(PathBuf::from)
        .unwrap_or_else(|| smoke_dir.join("runner.mjs"));
    let alpine_erofs = fetch_alpine_erofs(&smoke_dir);
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();

    let guest_dir = base.join("guest-state");
    fs::create_dir_all(&guest_dir).unwrap();
    let work_dir = base.join("work");
    fs::create_dir_all(&work_dir).unwrap();
    fs::write(work_dir.join("before.txt"), "host-before-chk\n").unwrap();

    let agentd_bin = UnkernelBackend::resolve_agentd_bin(base).expect("resolve aarch64 agentd");

    // Helper to build a Config for either boot or restore.
    let make_config = |name: &str, id: i32, agent_sock: PathBuf| {
        let lock_file = fs::File::create(base.join(format!("lifecycle-{id}.lock"))).unwrap();
        Config {
            backend: VmBackendKind::Unkernel,
            retention_source: None,
            agent_transport: AgentTransportProfile::Combined,
            sandbox_name: name.into(),
            sandbox_id: id,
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
            agent_sock_path: agent_sock,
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
                rootfs_disk: Some(alpine_erofs.clone()),
                rootfs_disk_format: Some("raw".into()),
                rootfs_disk_readonly: true,
                rootfs_disk_spec: None,
                rootfs_disk_runtime_owned: false,
                rootfs_vmdk: None,
                rootfs_upper: None,
                rootfs_upper_spec: None,
                mounts: vec![format!("work:{}", work_dir.display())],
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
                    dir_mounts: vec![BootstrapDirMount {
                        tag: "work".into(),
                        guest_path: "/workspace".into(),
                        flags: BootstrapMountFlags::default(),
                    }],
                    hostname: Some("msb-chk-unkernel".into()),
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
        }
    };

    // --- Phase 1: Boot VM #1, mutate guest RAM, capture checkpoint via worker-control.sock ---
    let agent_sock_1 = base.join("agent1.sock");
    let control_sock_1 = base.join("control1.sock");
    let worker_ctl_sock_1 = base.join("worker-ctl1.sock");
    let cfg1 = make_config("unkernel-chk-1", 10, agent_sock_1.clone());
    let plan1 = UnkernelBackend::new()
        .translate(
            &cfg1,
            &UnkernelHostEndpoints {
                guest_dir: guest_dir.clone(),
                agentd_bin: agentd_bin.clone(),
                control_sock: control_sock_1.clone(),
                bulk_sock: None,
                net: None,
                worker_control_sock: Some(worker_ctl_sock_1.clone()),
                restore_snapshot: None,
                kernel_log: None,
                dgram_bridge_sock: None,
            },
        )
        .unwrap();

    let spec1 = base.join("launch-1.json");
    fs::write(&spec1, serde_json::to_vec_pretty(&plan1.spec).unwrap()).unwrap();

    let shared1 = Arc::new(ConsoleSharedState::new());
    let relay1 = AgentRelay::new_with_bulk(&agent_sock_1, Arc::clone(&shared1), None)
        .await
        .unwrap();
    let mut boot_frame = Vec::new();
    codec::encode_to_buf(
        &Message::with_payload(MessageType::Bootstrap, 0, &plan1.bootstrap).unwrap(),
        &mut boot_frame,
    )
    .unwrap();
    shared1.rx_ring.push(boot_frame).unwrap();
    shared1.rx_wake.wake();

    let _bridge1 = AgentConsoleStreamBridge::spawn(
        tokio::net::UnixListener::bind(&control_sock_1).unwrap(),
        Arc::clone(&shared1),
    );
    let mut worker1 = Command::new("node")
        .arg(&runner_script)
        .arg(&spec1)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    let (sd1_tx, sd1_rx) = tokio::sync::watch::channel(false);
    let (dr1_tx, _dr1_rx) = tokio::sync::mpsc::channel(1);
    let (rdy1_tx, rdy1_rx) = tokio::sync::oneshot::channel();
    let relay1_task = tokio::spawn(async move {
        let ready = tokio::task::spawn_blocking(move || {
            let mut relay = relay1;
            relay.wait_ready()?;
            Ok::<_, microsandbox_runtime::RuntimeError>(relay)
        })
        .await
        .unwrap();
        match ready {
            Ok(relay) => {
                let _ = rdy1_tx.send(Ok(()));
                let _ = relay.run(sd1_rx, dr1_tx).await;
            }
            Err(err) => {
                let _ = rdy1_tx.send(Err(err));
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(30), rdy1_rx)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let client1 = AgentClient::connect(&agent_sock_1).await.unwrap();
    let (_, stderr, code) = run_exec(
        &client1,
        "/bin/sh",
        &["-c", "echo survived-host-checkpoint > /tmp/chk.txt"],
    )
    .await;
    assert_eq!(code, 0, "write before checkpoint failed: {stderr}");

    // Invalid attempt IDs must fail before gating/fencing guest input.
    let bad_err = UnkernelBackend::request_worker_snapshot(
        &worker_ctl_sock_1,
        &shared1,
        "bad id",
        &["work".to_string()],
        &base.join("checkpoint-bad").join("unkernel-memory.bin"),
        false,
    )
    .await
    .expect_err("invalid attempt id must be rejected");
    assert!(
        bad_err.to_string().contains("printable ASCII"),
        "unexpected invalid-id error: {bad_err}"
    );
    let (stdout, stderr, code) = run_exec(&client1, "/bin/sh", &["-c", "echo still-alive"]).await;
    assert_eq!(code, 0, "exec after invalid attempt id failed: {stderr}");
    assert_eq!(stdout.trim(), "still-alive");

    // Concurrent live (`stop: false`) captures must serialize cleanly without disconnecting the relay.
    let mount_tags = ["work".to_string()];
    let live_a = base.join("checkpoint-live-a").join("unkernel-memory.bin");
    let live_b = base.join("checkpoint-live-b").join("unkernel-memory.bin");
    let (bytes_a, bytes_b) = tokio::join!(
        UnkernelBackend::request_worker_snapshot(
            &worker_ctl_sock_1,
            &shared1,
            "relay-live-a",
            &mount_tags,
            &live_a,
            false,
        ),
        UnkernelBackend::request_worker_snapshot(
            &worker_ctl_sock_1,
            &shared1,
            "relay-live-b",
            &mount_tags,
            &live_b,
            false,
        ),
    );
    assert!(
        bytes_a.expect("concurrent live snapshot A") > 1024,
        "expected non-empty live snapshot A"
    );
    assert!(
        bytes_b.expect("concurrent live snapshot B") > 1024,
        "expected non-empty live snapshot B"
    );
    let (stdout, stderr, code) =
        run_exec(&client1, "/bin/sh", &["-c", "echo after-concurrent"]).await;
    assert_eq!(code, 0, "exec after concurrent snapshots failed: {stderr}");
    assert_eq!(stdout.trim(), "after-concurrent");

    // Capture parked memory snapshot via guest freeze + worker-control.sock!
    let snapshot_attempt = "relay-checkpoint-1";
    let snapshot_bin = base.join("checkpoint-1").join("unkernel-memory.bin");
    let snap_bytes = UnkernelBackend::request_worker_snapshot(
        &worker_ctl_sock_1,
        &shared1,
        snapshot_attempt,
        &["work".to_string()],
        &snapshot_bin,
        true,
    )
    .await
    .expect("capture unkernel snapshot over worker-control.sock");
    assert!(
        snap_bytes > 1024,
        "expected non-empty snapshot, got {snap_bytes}"
    );

    let _ = tokio::task::spawn_blocking(move || worker1.wait())
        .await
        .unwrap()
        .unwrap();
    let _ = sd1_tx.send(true);
    shared1.close();
    relay1_task.abort();

    // --- Phase 2: Restore VM #2 from snapshot_bin through a brand-new AgentRelay! ---
    let agent_sock_2 = base.join("agent2.sock");
    let control_sock_2 = base.join("control2.sock");
    let cfg2 = make_config("unkernel-chk-2", 11, agent_sock_2.clone());
    let plan2 = UnkernelBackend::new()
        .translate(
            &cfg2,
            &UnkernelHostEndpoints {
                guest_dir: guest_dir.clone(),
                agentd_bin,
                control_sock: control_sock_2.clone(),
                bulk_sock: None,
                net: None,
                worker_control_sock: None,
                restore_snapshot: Some(snapshot_bin),
                kernel_log: None,
                dgram_bridge_sock: None,
            },
        )
        .unwrap();

    let spec2 = base.join("launch-2.json");
    fs::write(&spec2, serde_json::to_vec_pretty(&plan2.spec).unwrap()).unwrap();

    // Notice: NO core.bootstrap pushed! agentd reconnects, remounts 9P, and emits core.ready.
    let shared2 = Arc::new(ConsoleSharedState::new());
    let relay2 = AgentRelay::new_with_bulk(&agent_sock_2, Arc::clone(&shared2), None)
        .await
        .unwrap();
    let _bridge2 = AgentConsoleStreamBridge::spawn(
        tokio::net::UnixListener::bind(&control_sock_2).unwrap(),
        Arc::clone(&shared2),
    );
    let mut worker2 = Command::new("node")
        .arg(&runner_script)
        .arg(&spec2)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    let (sd2_tx, sd2_rx) = tokio::sync::watch::channel(false);
    let (dr2_tx, _dr2_rx) = tokio::sync::mpsc::channel(1);
    let (rdy2_tx, rdy2_rx) = tokio::sync::oneshot::channel();
    let relay2_task = tokio::spawn(async move {
        let ready = tokio::task::spawn_blocking(move || {
            let mut relay = relay2;
            relay.wait_ready()?;
            relay.thaw_reconnected_workload(snapshot_attempt)?;
            Ok::<_, microsandbox_runtime::RuntimeError>(relay)
        })
        .await
        .unwrap();
        match ready {
            Ok(relay) => {
                let _ = rdy2_tx.send(Ok(()));
                let _ = relay.run(sd2_rx, dr2_tx).await;
            }
            Err(err) => {
                let _ = rdy2_tx.send(Err(err));
            }
        }
    });
    let ready2 = tokio::time::timeout(Duration::from_secs(6), rdy2_rx).await;
    if ready2.is_err() {
        let _ = worker2.kill();
        let _ = worker2.wait();
        shared2.close();
        relay2_task.abort();
        panic!("timed out waiting for restored AgentRelay ready");
    }
    ready2.unwrap().unwrap().unwrap();

    let client2 = AgentClient::connect(&agent_sock_2).await.unwrap();
    let (stdout, stderr, code) = run_exec(
        &client2,
        "/bin/sh",
        &[
            "-c",
            "set -e; cat /tmp/chk.txt; cat /workspace/before.txt; echo after-restore > /workspace/after.txt",
        ],
    )
    .await;
    assert_eq!(code, 0, "post-restore exec failed: {stderr}");
    assert!(
        stdout.contains("survived-host-checkpoint"),
        "stdout={stdout}"
    );
    assert!(stdout.contains("host-before-chk"), "stdout={stdout}");
    assert_eq!(
        fs::read_to_string(work_dir.join("after.txt")).unwrap(),
        "after-restore\n"
    );

    let _ = client2
        .stream(MessageType::Shutdown, &serde_json::json!({}))
        .await;
    let status2 = tokio::task::spawn_blocking(move || worker2.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status2.success(), "restored worker exited with {status2}");

    let _ = sd2_tx.send(true);
    shared2.close();
    relay2_task.abort();
}
