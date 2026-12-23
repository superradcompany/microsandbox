//! Unit tests for the `unkernel` host backend.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

use microsandbox_image::checkpoint::{
    CaptureIntent, CheckpointGeometry, CheckpointManifest, ContentRef, LocalObjectStore,
    MemoryCaptureMode, MemoryExtent, MemoryExtentContent, MemoryManifest, ObjectId,
};
#[cfg(feature = "net")]
use microsandbox_network::config::MultiTenantConfig;
use microsandbox_protocol::bootstrap::{
    BootstrapBlockRoot, BootstrapBlockRootUpper, BootstrapDiskMount, BootstrapIpv4, BootstrapIpv6,
    BootstrapMountFlags, BootstrapNetwork, BootstrapSecurityProfile, GuestBootstrap,
};
use microsandbox_protocol::codec;
use microsandbox_protocol::core::{
    CoreError, CoreErrorKind, Ready, WORKLOAD_TRANSPORT_BARRIER_VERSION, WorkloadFailure,
    WorkloadFailureDisposition, WorkloadThaw, WorkloadThawMode, WorkloadThawed,
};
use microsandbox_protocol::message::{Message, MessageType};
use microsandbox_protocol::{
    AGENT_BACKEND_WASM, AGENT_ROOTFS_SHARE_CMDLINE_PREFIX, AGENT_TRANSPORT_DUAL_PORT_CMDLINE,
    AGENT_TRANSPORT_RECONNECT_CMDLINE, ROOTFS_SHARE_TAG, RUNTIME_FS_TAG,
};
use microsandbox_types::{TransparentHugePagePolicy, VsockRouteSpec, VsockSocketType};
use msb_krun::DiskImageFormat;

use super::super::{VmBackend, VmBackendKind};
#[cfg(all(unix, feature = "net"))]
use super::net_bridge::{complete_kwnet_tx_checksum, fold_internet_checksum};
use super::restore::resolve_unkernel_checkpoint_dir;
use super::translate::{UNKERNEL_MAX_CPUS, disk_virtual_capacity};
use super::worker_client::verify_snapshot_attempt_id;
use super::*;
use crate::checkpoint::{CachedMemoryRegion, LocalBranchState, LocalMemory};
use crate::console::ConsoleSharedState;
use crate::ipc::SandboxLifecycleGuard;
use crate::launch::{CheckpointRestoreConfig, FileMountConfig};
use crate::runner::workload_control::WORKLOAD_CONTROL_ID;
use crate::vm::{
    AgentTransportProfile, Config, DiskMountSpec, UpperLayerSpec, UpperSpec, VmConfig,
};

#[test]
fn worker_discovery_ignores_ambient_checkout() {
    const CHILD: &str = "MSB_TEST_WORKER_DISCOVERY";
    if let Some(mode) = env::var_os(CHILD) {
        let result = UnkernelBackend::resolve_worker_launcher(None);
        if mode == "explicit" {
            let script = UnkernelBackend::resolve_runner_script().unwrap();
            assert_eq!(
                script,
                env::current_dir()
                    .unwrap()
                    .join("scripts/smoke/unkernel/runner.mjs")
            );
        } else {
            assert!(result.is_err());
        }
        return;
    }

    let checkout = tempfile::tempdir().unwrap();
    let runner = checkout.path().join("scripts/smoke/unkernel/runner.mjs");
    fs::create_dir_all(runner.parent().unwrap()).unwrap();
    fs::write(&runner, "// fixture").unwrap();

    for mode in ["ambient", "explicit"] {
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .arg("worker_discovery_ignores_ambient_checkout")
            .current_dir(checkout.path())
            .env_remove(ENV_UNKERNEL_RUNNER)
            .env_remove(ENV_UNKERNEL_BIN)
            .env(CHILD, mode);
        if mode == "explicit" {
            command.env(ENV_UNKERNEL_RUNNER, "scripts/smoke/unkernel/runner.mjs");
        }
        assert!(command.status().unwrap().success());
    }
}

#[test]
fn disk_format_serializes_exact_wire_strings() {
    for (format, expected) in [
        (UnkernelDiskFormat::Raw, "raw"),
        (UnkernelDiskFormat::Vmdk, "vmdk"),
        (UnkernelDiskFormat::Qcow2, "qcow2"),
        (UnkernelDiskFormat::Unavailable, "unavailable"),
    ] {
        assert_eq!(serde_json::to_value(format).unwrap(), expected);
        assert_eq!(
            serde_json::from_value::<UnkernelDiskFormat>(serde_json::json!(expected)).unwrap(),
            format
        );
        assert_eq!(format.to_string(), expected);
        assert_eq!(expected.parse::<UnkernelDiskFormat>().unwrap(), format);
    }
}

#[test]
fn restore_resolves_canonical_manifest_version_and_freeze_attempt() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(UNKERNEL_CHECKPOINT_MEMORY), b"memory").unwrap();
    let mut manifest = serde_json::json!({
        "backend": AGENT_BACKEND_WASM, "version": 1, "checkpoint_id": "capture",
        "memory_file": UNKERNEL_CHECKPOINT_MEMORY, "memory_bytes": 6,
        "cpus": 1, "memory_mib": 256, "disks": [], "workload_frozen": false,
    });
    let resolve = |state: &serde_json::Value| {
        fs::write(
            dir.path().join(UNKERNEL_CHECKPOINT_MANIFEST),
            state.to_string(),
        )
        .unwrap();
        resolve_unkernel_checkpoint_dir(dir.path(), None, None, 0)
            .map(|restore| restore.frozen_attempt)
    };

    assert_eq!(resolve(&manifest).unwrap(), None);
    for field in ["workload_frozen", "disks"] {
        let mut missing = manifest.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(resolve(&missing).is_err());
    }
    manifest["freeze_attempt"] = "stray".into();
    assert!(resolve(&manifest).is_err());
    manifest["workload_frozen"] = true.into();
    for invalid in [
        serde_json::Value::Null,
        "".into(),
        "bad id".into(),
        "a".repeat(129).into(),
    ] {
        manifest["freeze_attempt"] = invalid;
        assert!(resolve(&manifest).is_err());
    }
    manifest["freeze_attempt"] = "pause".into();
    assert_eq!(resolve(&manifest).unwrap(), Some("pause".into()));
    manifest["version"] = 2.into();
    assert!(
        resolve(&manifest)
            .unwrap_err()
            .to_string()
            .contains("version=2")
    );
}

#[test]
fn canonical_branch_requires_the_requested_branch_and_execution_id() {
    let dir = tempfile::tempdir().unwrap();
    let memory = dir.path().join(UNKERNEL_CHECKPOINT_MEMORY);
    fs::write(&memory, b"memory").unwrap();
    let state = serde_json::json!({
        "backend": AGENT_BACKEND_WASM, "version": 1, "checkpoint_id": "branch-a",
        "memory_file": UNKERNEL_CHECKPOINT_MEMORY, "memory_bytes": 6,
        "cpus": 1, "memory_mib": 256, "disks": [], "workload_frozen": false,
    })
    .to_string();
    fs::write(dir.path().join(UNKERNEL_CHECKPOINT_MANIFEST), &state).unwrap();
    let mut request = CheckpointRestoreConfig {
        local_branch: true,
        closure: dir.path().into(),
        checkpoint_id: "branch-a".into(),
        ..Default::default()
    };
    let resolve = |request: &CheckpointRestoreConfig| {
        resolve_unkernel_checkpoint_dir(dir.path(), Some(request), Some(dir.path()), 0)
    };
    assert!(resolve(&request).is_err());

    let mut branch = LocalBranchState {
        id: "branch-a".into(),
        architecture: env::consts::ARCH.into(),
        pause_generation: 1,
        execution_state: ObjectId::from_bytes(state.as_bytes()).unwrap(),
        devices: vec![],
        resources: vec![],
        disks: vec![],
        owned_volumes: vec![],
        memory: LocalMemory {
            path: memory.clone(),
            memfd_lease: None,
            regions: vec![CachedMemoryRegion {
                guest_address: 0,
                file_offset: 0,
                length: 6,
            }],
            generation: 1,
            topology: 1,
        },
        vcpus: 1,
        max_cpus: 1,
        memory_mib: 256,
        max_memory_mib: 256,
    };
    let write_branch = |branch: &LocalBranchState| {
        fs::write(
            dir.path().join("branch.json"),
            serde_json::to_vec(branch).unwrap(),
        )
        .unwrap()
    };
    write_branch(&branch);
    let admitted = resolve(&request).unwrap();
    assert_eq!(admitted.memory, memory);
    assert_eq!(
        admitted.memory_sha256.as_deref(),
        Some(ObjectId::from_bytes(b"memory").unwrap().hex())
    );

    branch.memory.path = dir.path().join("other/branches/branch-a-4096.ram");
    write_branch(&branch);
    assert!(resolve(&request).is_err());
    branch.memory.path = dir.path().join("branches/branch-a-4096.ram");
    write_branch(&branch);
    assert!(resolve(&request).is_ok());
    branch.memory.regions[0].length = 5;
    write_branch(&branch);
    assert!(resolve(&request).is_err());
    branch.memory.regions[0].length = 6;
    write_branch(&branch);
    fs::write(&memory, b"short").unwrap();
    assert!(resolve(&request).is_err());
    fs::remove_file(&memory).unwrap();
    fs::create_dir(&memory).unwrap();
    assert!(resolve(&request).is_err());
    fs::remove_dir(&memory).unwrap();
    #[cfg(unix)]
    {
        let other = dir.path().join("other");
        fs::write(&other, b"memory").unwrap();
        std::os::unix::fs::symlink(other, &memory).unwrap();
        assert!(resolve(&request).is_err());
        fs::remove_file(&memory).unwrap();
    }
    fs::write(&memory, b"memory").unwrap();
    request.checkpoint_id = "branch-b".into();
    assert!(resolve(&request).is_err());
    branch.id = request.checkpoint_id.clone();
    write_branch(&branch);
    assert!(resolve(&request).is_err());
}

#[test]
fn standalone_restore_rejects_qcow2_backing_but_explicit_chains_allow_it() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base.raw");
    let head = dir.path().join("head.qcow2");
    fs::write(&base, [0; 4096]).unwrap();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(microsandbox_image::checkpoint::create_qcow2_overlay(
            &head, 4096, &base, "raw",
        ))
        .unwrap();

    assert!(
        disk_virtual_capacity(&head, UnkernelDiskFormat::Qcow2, true)
            .is_err_and(|err| err.to_string().contains("backing file"))
    );
    assert_eq!(
        disk_virtual_capacity(&head, UnkernelDiskFormat::Qcow2, false).unwrap(),
        4096
    );
}

fn minimal_config(dir: &Path) -> Config {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let run_dir = dir.join("run");
    fs::create_dir_all(&run_dir).unwrap();
    let lifecycle_guard = SandboxLifecycleGuard::try_acquire(&run_dir, &format!("demo-{id}"))
        .unwrap()
        .unwrap();
    Config {
        backend: VmBackendKind::Unkernel,
        retention_source: None,
        agent_transport: AgentTransportProfile::Combined,
        sandbox_name: "demo".into(),
        sandbox_id: 1,
        log_level: None,
        sandbox_db_path: dir.join("sandbox.db"),
        sandbox_db_connect_timeout_secs: 5,
        log_dir: dir.join("logs"),
        runtime_dir: dir.join("runtime"),
        sandboxes_dir: dir.to_path_buf(),
        run_dir,
        lifecycle_guard,
        cpu_lease_dir: dir.join("cpu"),
        writeback_lease_dir: dir.join("wb"),
        block_writeback_pool_bytes: None,
        agent_sock_path: dir.join("agent.sock"),
        startup_command: None,
        #[cfg(unix)]
        startup_fd: None,
        #[cfg(windows)]
        startup_pipe: None,
        #[cfg(unix)]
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
            guest_clock: microsandbox_types::GuestClockPolicy::default(),
            memory_cache_dir: None,
            vcpus: 2,
            memory_mib: 512,
            max_cpus: 2,
            max_memory_mib: 512,
            cpu_placement: microsandbox_types::CpuPlacement::default(),
            placement_profile_name: None,
            placement_profile: None,
            fs_state_limit_bytes: None,
            block_writeback_limit_bytes: None,
            rootfs_path: None,
            rootfs_follow_root_symlinks: false,
            rootfs_disk: None,
            rootfs_disk_format: None,
            rootfs_disk_readonly: false,
            rootfs_disk_spec: None,
            rootfs_disk_runtime_owned: false,
            rootfs_vmdk: Some(PathBuf::from("/images/alpine.vmdk")),
            rootfs_upper: Some(PathBuf::from("/sbx/upper.ext4")),
            rootfs_upper_spec: None,
            mounts: vec!["work:/host/work:ro".into()],
            owned_volumes: vec![],
            file_mounts: vec![FileMountConfig {
                mount: "cfg0:/host/app.toml:ro".into(),
                filename: "app.toml".into(),
            }],
            disks: vec![DiskMountSpec {
                id: "data0".into(),
                host: PathBuf::from("/sbx/data.img"),
                layers: vec![],
                guest: "/data".into(),
                format: DiskImageFormat::Raw,
                fstype: Some("ext4".into()),
                readonly: false,
                snapshot_owned: false,
                lifecycle_owned: false,
            }],
            vsock: vec![VsockRouteSpec {
                host_socket: PathBuf::from("/tmp/app.sock"),
                port: 7000,
                socket_type: VsockSocketType::Stream,
            }],
            backends: vec![],
            init_path: None,
            bootstrap: GuestBootstrap {
                disk_mounts: vec![BootstrapDiskMount {
                    id: "data0".into(),
                    guest_path: "/data".into(),
                    fstype: Some("ext4".into()),
                    flags: Default::default(),
                }],
                ..GuestBootstrap::default()
            },
            exec_path: None,
            exec_args: vec![],
            #[cfg(feature = "net")]
            network: microsandbox_network::ResolvedNetworkConfig::default(),
            #[cfg(feature = "net")]
            deployment_profile: microsandbox_types::DeploymentProfile::default(),
            #[cfg(feature = "net")]
            multi_tenant: MultiTenantConfig::default(),
            #[cfg(feature = "net")]
            sandbox_slot: 0,
            checkpoint_restore: None,
        },
    }
}

fn endpoints() -> UnkernelHostEndpoints {
    UnkernelHostEndpoints {
        guest_dir: PathBuf::from("/sbx/guest-state"),
        agentd_bin: PathBuf::from("/build/agentd"),
        control_sock: PathBuf::from("/run/control.sock"),
        bulk_sock: Some(PathBuf::from("/run/bulk.sock")),
        net: None,
        worker_control_sock: None,
        restore_snapshot: None,
        kernel_log: None,
        dgram_bridge_sock: None,
    }
}

#[cfg(unix)]
#[test]
fn worker_requires_only_used_capabilities_and_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut spec = UnkernelBackend::new()
        .translate(&minimal_config(dir.path()), &endpoints())
        .unwrap()
        .spec;
    let script = dir.path().join("probe.sh");
    let launcher = UnkernelWorkerLauncher::NodeScript {
        node: "/bin/sh".into(),
        script: script.clone(),
    };
    launcher.require_capabilities(&spec).unwrap();
    let probe = |spec: &UnkernelLaunchSpec, response: &str, status: i32| {
        fs::write(
            &script,
            format!(
                r#"[ "$1" = "--capabilities" ] || exit 2
echo '{response}'
exit {status}
"#
            ),
        )
        .unwrap();
        launcher.require_capabilities(spec)
    };

    spec.restore_snapshot = Some("raw".into());
    for bad in ["", "invalid", "{}", r#"{"p9_state_restore":"true"}"#] {
        let err = probe(&spec, bad, 0).unwrap_err();
        assert!(
            err.to_string()
                .contains("upgrade or reinstall the wasm runtime component"),
            "{err}"
        );
    }
    let p9 = r#"{"p9_state_restore":true}"#;
    assert!(probe(&spec, p9, 1).is_err());
    probe(&spec, p9, 0).unwrap();
    spec.restore_memory_bytes = Some(6);
    assert!(
        probe(&spec, p9, 0)
            .unwrap_err()
            .to_string()
            .contains("verified_restore_memory")
    );
    spec.disk_identities
        .insert("wdc".into(), ["1".into(), "2".into()]);
    spec.disks[0].unavailable = true;
    let mut all = serde_json::json!({"p9_state_restore":true, "verified_restore_memory":true,
        "managed_disk_identity":true, "unavailable_block_device":true});
    probe(&spec, &all.to_string(), 0).unwrap();
    for name in ["managed_disk_identity", "unavailable_block_device"] {
        all[name] = false.into();
        assert!(
            probe(&spec, &all.to_string(), 0)
                .unwrap_err()
                .to_string()
                .contains(name)
        );
        all[name] = true.into();
    }

    // A stalled worker must be terminated and reaped at the deadline.
    fs::write(&script, "exec sleep 10\n").unwrap();
    let started = Instant::now();
    let err = launcher
        .require_capabilities_with_timeout(&spec, Duration::from_millis(120))
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "probe hung past deadline: {:?}",
        started.elapsed()
    );

    // A descendant holding stdout open after the direct child exits must still hit the deadline.
    fs::write(&script, "sleep 2 &\nexit 0\n").unwrap();
    let started = Instant::now();
    let err = launcher
        .require_capabilities_with_timeout(&spec, Duration::from_millis(120))
        .unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "probe hung after child exit: {:?}",
        started.elapsed()
    );

    // Oversized capability output must fail closed rather than buffering unbounded stdout.
    fs::write(&script, "head -c 20000 /dev/zero | tr '\\0' 'a'\n").unwrap();
    let err = launcher.require_capabilities(&spec).unwrap_err();
    assert!(err.to_string().contains("exceeds limit"), "{err}");
}

#[test]
fn translate_maps_oci_erofs_extra_disks_shares_and_vsock() {
    let dir = tempfile::tempdir().unwrap();
    let backend = UnkernelBackend::new();
    let config = minimal_config(dir.path());
    let plan = backend.translate(&config, &endpoints()).unwrap();

    assert_eq!(plan.spec.cpus, 2);
    assert_eq!(plan.spec.memory_mib, 512);
    assert_eq!(plan.spec.disks.len(), 3);
    assert_eq!(plan.spec.disks[0].guest_name, "wda");
    assert_eq!(plan.spec.disks[0].format, UnkernelDiskFormat::Vmdk);
    assert!(plan.spec.disks[0].readonly);
    assert_eq!(plan.spec.disks[1].guest_name, "wdb");
    assert_eq!(plan.spec.disks[1].format, UnkernelDiskFormat::Raw);
    assert!(!plan.spec.disks[1].readonly);
    assert_eq!(plan.spec.disks[2].guest_name, "wdc");

    assert_eq!(
        plan.bootstrap.block_root,
        Some(BootstrapBlockRoot::OciErofs {
            lower: "/dev/wda".into(),
            upper: BootstrapBlockRootUpper::Device {
                device: "/dev/wdb".into(),
                fstype: "ext4".into(),
            },
        })
    );
    assert_eq!(plan.bootstrap.disk_mounts[0].id, "wdc");

    assert_eq!(plan.spec.shares.len(), 3);
    assert_eq!(
        plan.spec.shares[0],
        UnkernelShareSpec::Directory {
            tag: RUNTIME_FS_TAG.into(),
            host_path: PathBuf::from("/sbx/guest-state"),
            private_copy: false,
            readonly: false,
        }
    );
    assert_eq!(
        plan.spec.shares[1],
        UnkernelShareSpec::Directory {
            tag: "work".into(),
            host_path: PathBuf::from("/host/work"),
            private_copy: false,
            readonly: true,
        }
    );
    assert_eq!(
        plan.spec.shares[2],
        UnkernelShareSpec::SingleFile {
            tag: "cfg0".into(),
            host_path: PathBuf::from("/host/app.toml"),
            filename: "app.toml".into(),
            readonly: true,
        }
    );
    assert!(plan.spec.cmdline.contains("microsandbox.backend=unkernel"));
    assert!(plan.spec.cmdline.contains("microsandbox.runtime_fs=9p"));
    assert!(
        plan.spec
            .cmdline
            .contains(AGENT_TRANSPORT_DUAL_PORT_CMDLINE)
    );
    assert_eq!(plan.spec.vsock_routes.len(), 1);
    assert_eq!(plan.spec.vsock_routes[0].port, 7000);
}

#[test]
fn validate_rejects_unsupported_hardware_vm_features() {
    let dir = tempfile::tempdir().unwrap();
    let backend = UnkernelBackend::new();

    let mut nested = minimal_config(dir.path());
    nested.vm.nested_virt = true;
    assert!(
        backend
            .validate(&nested)
            .unwrap_err()
            .to_string()
            .contains("nested virtualization")
    );

    let mut soft_scale_cpu = minimal_config(dir.path());
    soft_scale_cpu.vm.max_cpus = 4;
    assert!(backend.validate(&soft_scale_cpu).is_ok());
    let plan = backend.translate(&soft_scale_cpu, &endpoints()).unwrap();
    assert_eq!(plan.spec.cpus, 2);
    assert_eq!(plan.spec.max_cpus, Some(4));

    let mut too_many_cpus = minimal_config(dir.path());
    too_many_cpus.vm.max_cpus = UNKERNEL_MAX_CPUS + 1;
    assert!(
        backend
            .validate(&too_many_cpus)
            .unwrap_err()
            .to_string()
            .contains("vCPUs")
    );

    let mut soft_scale_mem = minimal_config(dir.path());
    soft_scale_mem.vm.max_memory_mib = 1024;
    assert!(backend.validate(&soft_scale_mem).is_ok());
    let mem_plan = backend.translate(&soft_scale_mem, &endpoints()).unwrap();
    assert_eq!(mem_plan.spec.memory_mib, 512);
    assert_eq!(mem_plan.spec.max_memory_mib, Some(1024));

    let mut dgram = minimal_config(dir.path());
    dgram.vm.vsock[0].socket_type = VsockSocketType::Dgram;
    #[cfg(unix)]
    {
        assert!(backend.validate(&dgram).is_ok());
        let dgram_plan = backend.translate(&dgram, &endpoints()).unwrap();
        assert_eq!(
            dgram_plan.spec.vsock_routes[0].socket_type,
            VsockSocketType::Dgram
        );
    }
    #[cfg(not(unix))]
    assert!(
        backend
            .validate(&dgram)
            .unwrap_err()
            .to_string()
            .contains("stream routes")
    );

    let mut ipv6 = minimal_config(dir.path());
    ipv6.vm.bootstrap.network = Some(BootstrapNetwork {
        interface: "eth0".into(),
        mac: [0x02, 0, 0, 0, 0, 1],
        mtu: 1500,
        ipv4: Some(BootstrapIpv4 {
            address: Ipv4Addr::new(10, 0, 2, 15),
            prefix_len: 24,
            gateway: Ipv4Addr::new(10, 0, 2, 2),
            dns: Some(Ipv4Addr::new(10, 0, 2, 3)),
        }),
        ipv6: Some(BootstrapIpv6 {
            address: Ipv6Addr::LOCALHOST,
            prefix_len: 128,
            gateway: Ipv6Addr::LOCALHOST,
            dns: None,
        }),
    });
    assert!(backend.validate(&ipv6).is_ok());
}

#[cfg(all(unix, feature = "net"))]
#[test]
fn complete_kwnet_tx_checksum_fills_partial_tcp_syn_checksum() {
    // Real 74-byte TCP SYN captured from unkernel `kwnet` with Linux CHECKSUM_PARTIAL (0x585a).
    let mut frame = hex::decode(
        "026d73000101026d730001020800\
         4500003c419240004006a0feac100006ac100005\
         a3d8fe1e41b5674800000000a002faf0585a0000\
         020405b40402080aa4298faa0000000001030307",
    )
    .unwrap();

    complete_kwnet_tx_checksum(&mut frame);

    // Verify RFC 1071 ones'-complement verification over pseudo-header + completed TCP segment == 0xffff.
    let mut sum: u32 = 0;
    for chunk in frame[26..34].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    sum += 6 + 40;
    for chunk in frame[34..74].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    assert_eq!(fold_internet_checksum(sum), 0xffff);
    assert_ne!(&frame[50..52], &[0x58, 0x5a]);

    // Second call must be a no-op because the checksum is already completed.
    let completed = frame.clone();
    complete_kwnet_tx_checksum(&mut frame);
    assert_eq!(frame, completed);
}

#[test]
fn translate_supports_bind_rootfs_over_9p_and_rejects_symlink_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let rootfs_dir = dir.path().join("my-rootfs");
    fs::create_dir_all(&rootfs_dir).unwrap();

    let backend = UnkernelBackend::new();
    let mut cfg = minimal_config(dir.path());
    cfg.vm.rootfs_vmdk = None;
    cfg.vm.rootfs_upper = None;
    cfg.vm.rootfs_path = Some(rootfs_dir.clone());
    cfg.vm.disks.clear();
    cfg.vm.bootstrap.disk_mounts.clear();

    let plan = backend.translate(&cfg, &endpoints()).unwrap();
    assert!(plan.spec.disks.is_empty());
    assert!(plan.bootstrap.block_root.is_none());
    assert!(plan.spec.cmdline.contains(&format!(
        "{AGENT_ROOTFS_SHARE_CMDLINE_PREFIX}{ROOTFS_SHARE_TAG}"
    )));
    assert!(plan.spec.shares.iter().any(|share| matches!(
        share,
        UnkernelShareSpec::Directory { tag, host_path, readonly: false, private_copy: false }
            if tag == ROOTFS_SHARE_TAG && host_path == &rootfs_dir
    )));

    #[cfg(unix)]
    {
        let link = dir.path().join("rootfs-link");
        std::os::unix::fs::symlink(&rootfs_dir, &link).unwrap();
        cfg.vm.rootfs_path = Some(link);
        cfg.vm.rootfs_follow_root_symlinks = false;
        assert!(
            backend
                .validate(&cfg)
                .unwrap_err()
                .to_string()
                .contains("must not be a symlink")
        );
        cfg.vm.rootfs_follow_root_symlinks = true;
        assert!(backend.validate(&cfg).is_ok());
    }
}

#[test]
fn translate_maps_multi_layer_qcow2_upper_and_disk_chains() {
    let dir = tempfile::tempdir().unwrap();
    let backend = UnkernelBackend::new();
    let mut cfg = minimal_config(dir.path());
    cfg.vm.rootfs_upper_spec = Some(UpperSpec {
        layers: vec![
            UpperLayerSpec {
                path: PathBuf::from("/sbx/base.ext4"),
                format: DiskImageFormat::Raw,
            },
            UpperLayerSpec {
                path: PathBuf::from("/sbx/snap1.qcow2"),
                format: DiskImageFormat::Qcow2,
            },
            UpperLayerSpec {
                path: PathBuf::from("/sbx/head.qcow2"),
                format: DiskImageFormat::Qcow2,
            },
        ],
        read_only: false,
    });
    cfg.vm.disks[0].format = DiskImageFormat::Qcow2;
    cfg.vm.disks[0].host = PathBuf::from("/sbx/data.qcow2");

    let plan = backend.translate(&cfg, &endpoints()).unwrap();
    assert_eq!(plan.spec.disks[1].guest_name, "wdb");
    assert_eq!(plan.spec.disks[1].format, UnkernelDiskFormat::Qcow2);
    assert_eq!(plan.spec.disks[1].path, PathBuf::from("/sbx/head.qcow2"));
    assert_eq!(plan.spec.disks[1].layers.len(), 3);
    assert_eq!(plan.spec.disks[1].layers[0].format, UnkernelDiskFormat::Raw);
    assert_eq!(
        plan.spec.disks[1].layers[1].format,
        UnkernelDiskFormat::Qcow2
    );
    assert_eq!(
        plan.spec.disks[1].layers[2].format,
        UnkernelDiskFormat::Qcow2
    );
    assert_eq!(plan.spec.disks[2].guest_name, "wdc");
    assert_eq!(plan.spec.disks[2].format, UnkernelDiskFormat::Qcow2);
}

#[cfg(all(unix, feature = "net"))]
#[test]
fn complete_kwnet_tx_checksum_completes_ipv6_tcp_and_icmpv6_partial_checksums() {
    // Build an Ethernet + IPv6 + TCP packet with a Linux CHECKSUM_PARTIAL seed.
    let src: [u8; 16] = [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let dst: [u8; 16] = [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = 0x50; // data offset = 5 words
    tcp[13] = 0x02; // SYN
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());

    let mut pseudo: u32 = 0;
    for chunk in src.chunks_exact(2).chain(dst.chunks_exact(2)) {
        pseudo += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    pseudo += tcp.len() as u32;
    pseudo += 6u32;
    let seed = fold_internet_checksum(pseudo);
    tcp[16..18].copy_from_slice(&seed.to_be_bytes());

    let mut frame = vec![0u8; 14 + 40 + tcp.len()];
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60; // IPv6
    frame[18..20].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
    frame[20] = 6; // TCP
    frame[21] = 64;
    frame[22..38].copy_from_slice(&src);
    frame[38..54].copy_from_slice(&dst);
    frame[54..].copy_from_slice(&tcp);

    complete_kwnet_tx_checksum(&mut frame);

    // RFC 1071 verification: summing pseudo-header + completed TCP segment folds to 0xffff.
    let mut verify = u32::from(seed);
    for chunk in frame[54..].chunks_exact(2) {
        verify += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    assert_eq!(fold_internet_checksum(verify), 0xffff);
}

#[test]
fn translate_wires_custom_init_path_fs_state_limit_aslr_and_unavailable_shares() {
    let dir = tempfile::tempdir().unwrap();
    let backend = UnkernelBackend::new();

    let mut cfg = minimal_config(dir.path());
    cfg.agent_transport = AgentTransportProfile::Auto;
    cfg.vm.init_path = Some("/sbin/guest-init".into());
    cfg.vm.fs_state_limit_bytes = Some(123_456);
    cfg.vm.bootstrap.security_profile = BootstrapSecurityProfile::Restricted;

    let plan = backend.translate(&cfg, &endpoints()).unwrap();
    assert_eq!(plan.spec.agentd_bin, endpoints().agentd_bin);
    assert!(
        plan.spec
            .cmdline
            .split_whitespace()
            .any(|arg| arg == "init=/sbin/guest-init")
    );
    assert!(
        plan.spec
            .cmdline
            .contains(AGENT_TRANSPORT_RECONNECT_CMDLINE)
    );
    assert!(
        !plan
            .spec
            .cmdline
            .contains(AGENT_TRANSPORT_DUAL_PORT_CMDLINE)
    );
    assert_eq!(plan.spec.fs_state_limit_bytes, Some(123_456));
    assert!(plan.spec.cmdline.contains("microsandbox.aslr=1"));

    cfg.agent_transport = AgentTransportProfile::DualPortV1;
    let explicit = backend.translate(&cfg, &endpoints()).unwrap();
    assert!(
        explicit
            .spec
            .cmdline
            .contains(AGENT_TRANSPORT_DUAL_PORT_CMDLINE)
    );
    assert!(
        !explicit
            .spec
            .cmdline
            .contains(AGENT_TRANSPORT_RECONNECT_CMDLINE)
    );

    // Default profile keeps microsandbox.aslr=0 for JIT cache efficiency.
    cfg.vm.bootstrap.security_profile = BootstrapSecurityProfile::Default;
    let default_plan = backend.translate(&cfg, &endpoints()).unwrap();
    assert!(default_plan.spec.cmdline.contains("microsandbox.aslr=0"));

    // Unavailable share JSON serializes with `"kind": "unavailable"`.
    let unavail = UnkernelShareSpec::Unavailable {
        tag: "ext_missing".into(),
    };
    let encoded = serde_json::to_value(&unavail).unwrap();
    assert_eq!(encoded["kind"], "unavailable");
    assert_eq!(encoded["tag"], "ext_missing");
}

#[test]
fn verify_snapshot_attempt_id_matches_guest_contract() {
    assert!(verify_snapshot_attempt_id("checkpoint-1_ok").is_ok());
    assert!(verify_snapshot_attempt_id(&"a".repeat(128)).is_ok());

    assert!(verify_snapshot_attempt_id("").is_err());
    assert!(verify_snapshot_attempt_id("bad id").is_err());
    assert!(verify_snapshot_attempt_id("bad\tid").is_err());
    assert!(verify_snapshot_attempt_id("bad\nid").is_err());
    assert!(verify_snapshot_attempt_id("non-ascii-é").is_err());
    assert!(verify_snapshot_attempt_id(&"x".repeat(129)).is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn request_worker_snapshot_handles_pre_freeze_cancel_oversized_and_recovery_required() {
    let shared = Arc::new(ConsoleSharedState::new());
    shared.workload_control.install_ready(
        12,
        Ready {
            workload_transport_barrier_version: Some(WORKLOAD_TRANSPORT_BARRIER_VERSION),
            ..Ready::default()
        },
        false,
    );
    let mut writes = shared.workload_control.start();
    let sock = PathBuf::from("/tmp/unused-worker.sock");
    let out = PathBuf::from("/tmp/unused-snapshot.bin");

    // 1. Cancelling while awaiting parked_position() must not fence input.
    {
        let fut = UnkernelBackend::request_worker_snapshot(
            &sock,
            &shared,
            "cancel-before-freeze",
            &[],
            &out,
            false,
        );
        tokio::pin!(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
    }
    assert!(
        shared.workload_control.admit(false, 1).unwrap(),
        "pre-freeze cancellation must release the gate without fencing"
    );
    assert!(writes.try_recv().is_err());

    // 2. Oversized mount selector fails local encoding before sending or fencing.
    let shared_park = Arc::clone(&shared);
    let parker = tokio::spawn(async move {
        tokio::task::yield_now().await;
        shared_park.workload_control.park(false);
    });
    let oversized = vec!["x".repeat(4 * 1024 * 1024)];
    let err = UnkernelBackend::request_worker_snapshot(
        &sock,
        &shared,
        "oversized-selector",
        &oversized,
        &out,
        false,
    )
    .await
    .unwrap_err();
    parker.await.unwrap();
    assert!(
        !err.to_string().is_empty(),
        "oversized selector must return encode error"
    );
    assert!(writes.try_recv().is_err(), "no wire frame should be sent");
    assert!(
        shared.workload_control.admit(false, 1).unwrap(),
        "local encode failure must not fence input"
    );

    // 3. RecoveryRequired CoreError (even without "rollback failed" text)
    // must send WorkloadThaw(Continue) before releasing the gate.
    let shared_guest = Arc::clone(&shared);
    let guest = tokio::spawn(async move {
        tokio::task::yield_now().await;
        shared_guest.workload_control.park(false);

        let frame = writes.recv().await.expect("WorkloadFreeze frame");
        let req = codec::decode_message_frame(&frame.0).unwrap();
        assert_eq!(req.t, MessageType::WorkloadFreeze);
        shared_guest
            .workload_control
            .reply(
                Message::with_payload(
                    MessageType::CoreError,
                    WORKLOAD_CONTROL_ID,
                    &CoreError {
                        kind: CoreErrorKind::CapabilityUnavailable,
                        message: "freezer io failure".into(),
                        offending_type: Some(MessageType::WorkloadFreeze.as_str().into()),
                        init_failure: None,
                        workload_failure: Some(WorkloadFailure {
                            attempt_id: "io-recovery".into(),
                            disposition: WorkloadFailureDisposition::RecoveryRequired,
                        }),
                    },
                )
                .unwrap(),
            )
            .unwrap();

        let thaw_frame = writes.recv().await.expect("WorkloadThaw recovery frame");
        let thaw_req = codec::decode_message_frame(&thaw_frame.0).unwrap();
        assert_eq!(thaw_req.t, MessageType::WorkloadThaw);
        let thaw_payload = thaw_req.payload::<WorkloadThaw>().unwrap();
        assert_eq!(thaw_payload.attempt_id, "io-recovery");
        assert_eq!(thaw_payload.mode, WorkloadThawMode::Continue);
        shared_guest
            .workload_control
            .reply(
                Message::with_payload(
                    MessageType::WorkloadThawed,
                    WORKLOAD_CONTROL_ID,
                    &WorkloadThawed {
                        attempt_id: "io-recovery".into(),
                    },
                )
                .unwrap(),
            )
            .unwrap();
    });
    let err =
        UnkernelBackend::request_worker_snapshot(&sock, &shared, "io-recovery", &[], &out, false)
            .await
            .unwrap_err();
    guest.await.unwrap();
    assert!(err.to_string().contains("freezer io failure"));
    assert!(
        shared.workload_control.admit(false, 1).unwrap(),
        "confirmed recovery thaw must release gate without fencing"
    );
}

#[test]
fn tmpfs_upper_with_external_disk_keeps_root_guest_name_none() {
    let dir = tempfile::tempdir().unwrap();
    let lower = dir.path().join("lower.vmdk");
    let ext = dir.path().join("ext.raw");
    fs::write(&lower, vec![0u8; 4096]).unwrap();
    fs::write(&ext, vec![0u8; 8192]).unwrap();

    let mut config = minimal_config(dir.path());
    config.vm.rootfs_vmdk = Some(lower);
    config.vm.rootfs_upper = None;
    config.vm.rootfs_upper_spec = None;
    config.vm.disks = vec![DiskMountSpec {
        id: "disk_ext".into(),
        host: ext,
        layers: Vec::new(),
        guest: "/mnt/data".into(),
        format: DiskImageFormat::Raw,
        fstype: Some("ext4".into()),
        readonly: false,
        snapshot_owned: true,
        lifecycle_owned: false,
    }];
    config.vm.bootstrap = GuestBootstrap {
        disk_mounts: vec![BootstrapDiskMount {
            id: "disk_ext".into(),
            guest_path: "/mnt/data".into(),
            fstype: Some("ext4".into()),
            flags: Default::default(),
        }],
        ..GuestBootstrap::default()
    };

    let backend = UnkernelBackend::new();
    let plan = backend.translate(&config, &endpoints()).unwrap();
    assert_eq!(plan.root_guest_name, None);
    assert_eq!(
        plan.disk_guest_names.get("disk_ext").map(String::as_str),
        Some("wdb")
    );
    assert_eq!(plan.spec.disks.len(), 2);
    assert_eq!(plan.spec.disks[0].guest_name, "wda");
    assert!(plan.spec.disks[0].readonly);
    assert_eq!(plan.spec.disks[1].guest_name, "wdb");
    assert!(!plan.spec.disks[1].readonly);
}

#[test]
fn restored_additional_disk_topology_preserves_slot_order_and_rejects_mismatches() {
    let dir = tempfile::tempdir().unwrap();
    let lower = dir.path().join("lower.vmdk");
    let upper = dir.path().join("upper.ext4");
    let disk_a = dir.path().join("named_a.raw");
    let disk_b = dir.path().join("owned_b.raw");
    let disk_small = dir.path().join("small.raw");
    let disk_large = dir.path().join("large.raw");
    fs::write(&lower, vec![0u8; 4096]).unwrap();
    fs::write(&upper, vec![0u8; 4096]).unwrap();
    fs::write(&disk_a, vec![0u8; 16384]).unwrap();
    fs::write(&disk_b, vec![0u8; 16384]).unwrap();
    fs::write(&disk_small, vec![0u8; 8192]).unwrap();
    fs::write(&disk_large, vec![0u8; 32768]).unwrap();

    let closure = dir.path().join("closure");
    fs::create_dir_all(&closure).unwrap();
    fs::write(closure.join(UNKERNEL_CHECKPOINT_MEMORY), b"memory").unwrap();

    let store = LocalObjectStore::open(&closure).unwrap();
    let memory = store.put_bytes(b"memory").unwrap();
    let manifest = UnkernelCheckpointManifest {
        backend: AGENT_BACKEND_WASM.into(),
        version: 1,
        checkpoint_id: "cp-topo".into(),
        memory_file: memory.to_string(),
        memory_bytes: 6,
        cpus: 1,
        memory_mib: 256,
        live_cpus: None,
        live_memory_mib: None,
        actual_cpus: None,
        actual_memory_mib: None,
        workload_frozen: true,
        freeze_attempt: Some("cp-topo".into()),
        disks: vec![
            UnkernelDiskTopologyEntry {
                device_id: "named_a".into(),
                guest_name: "wdc".into(),
                guest_path: "/mnt/a".into(),
                capacity_bytes: 16384,
                readonly: false,
                lifecycle_owned: false,
                fstype: Some("ext4".into()),
                mount_flags: BootstrapMountFlags::default(),
            },
            UnkernelDiskTopologyEntry {
                device_id: "owned_b".into(),
                guest_name: "wdd".into(),
                guest_path: "/mnt/b".into(),
                capacity_bytes: 16384,
                readonly: false,
                lifecycle_owned: true,
                fstype: Some("ext4".into()),
                mount_flags: BootstrapMountFlags::default(),
            },
        ],
    };
    let exec_id = store
        .put_bytes(&serde_json::to_vec(&manifest).unwrap())
        .unwrap();
    let memory_manifest = MemoryManifest {
        schema: "microsandbox.memory/1".into(),
        architecture: env::consts::ARCH.into(),
        guest_page_size: 4096,
        topology_generation: 1,
        generation: 1,
        capture_mode: MemoryCaptureMode::Full,
        pause_generation: 0,
        extents: vec![MemoryExtent {
            start: 0,
            length: 6,
            content: MemoryExtentContent::Object(ContentRef {
                object: memory.clone(),
                object_offset: 0,
            }),
        }],
    };
    let mem_id = store
        .put_bytes(&memory_manifest.to_canonical_bytes().unwrap())
        .unwrap();
    let checkpoint = CheckpointManifest {
        schema: "microsandbox.checkpoint/1".into(),
        checkpoint_id: "cp-topo".into(),
        capture_intent: CaptureIntent::FullSnapshot,
        architecture: env::consts::ARCH.into(),
        geometry: CheckpointGeometry {
            vcpus: 1,
            max_vcpus: 1,
            memory_mib: 256,
            max_memory_mib: 256,
        },
        pause_generation: 0,
        execution_state: exec_id.clone(),
        memory: mem_id,
        disks: Vec::new(),
        owned_volumes: Vec::new(),
        devices: Vec::new(),
        resources: Vec::new(),
        requires: Vec::new(),
    };
    fs::write(
        closure.join("checkpoint.json"),
        checkpoint.to_canonical_bytes().unwrap(),
    )
    .unwrap();
    // A tampered loose sidecar must be ignored in favor of checkpoint.json's execution_state.
    fs::write(
        closure.join(UNKERNEL_CHECKPOINT_MANIFEST),
        r#"{"backend":"wasm","version":99}"#,
    )
    .unwrap();

    let make_config = |disks: Vec<DiskMountSpec>,
                       mounts: Vec<BootstrapDiskMount>,
                       unavailable: BTreeMap<String, String>| {
        let mut config = minimal_config(dir.path());
        config.vm.rootfs_vmdk = Some(lower.clone());
        config.vm.rootfs_upper = Some(upper.clone());
        config.vm.rootfs_upper_spec = None;
        config.vm.mounts.clear();
        config.vm.file_mounts.clear();
        config.vm.disks = disks;
        config.vm.bootstrap = GuestBootstrap {
            disk_mounts: mounts,
            ..GuestBootstrap::default()
        };
        config.vm.checkpoint_restore = Some(CheckpointRestoreConfig {
            closure: closure.clone(),
            checkpoint_root: ObjectId::from_bytes(&checkpoint.to_canonical_bytes().unwrap())
                .unwrap()
                .to_string(),
            checkpoint_id: "cp-topo".into(),
            memory_descriptor: false,
            local_branch: false,
            forked: false,
            network_gateway_mac: None,
            external_mount_policy: Default::default(),
            external_mounts: Vec::new(),
            unavailable_disks: unavailable,
        });
        config
    };

    let spec_a = |path: PathBuf, ro: bool, owned: bool| DiskMountSpec {
        id: "named_a".into(),
        host: path,
        layers: Vec::new(),
        guest: "/mnt/a".into(),
        format: DiskImageFormat::Raw,
        fstype: Some("ext4".into()),
        readonly: ro,
        snapshot_owned: true,
        lifecycle_owned: owned,
    };
    let spec_b = |path: PathBuf, ro: bool, owned: bool| DiskMountSpec {
        id: "owned_b".into(),
        host: path,
        layers: Vec::new(),
        guest: "/mnt/b".into(),
        format: DiskImageFormat::Raw,
        fstype: Some("ext4".into()),
        readonly: ro,
        snapshot_owned: true,
        lifecycle_owned: owned,
    };
    let mount_a = |fstype: &str, flags: BootstrapMountFlags| BootstrapDiskMount {
        id: "named_a".into(),
        guest_path: "/mnt/a".into(),
        fstype: Some(fstype.into()),
        flags,
    };
    let mount_b = || BootstrapDiskMount {
        id: "owned_b".into(),
        guest_path: "/mnt/b".into(),
        fstype: Some("ext4".into()),
        flags: BootstrapMountFlags::default(),
    };

    let backend = UnkernelBackend::new();

    // 1. Reversed launch order (owned_b before named_a) still binds captured slots wdc/wdd.
    let reversed = make_config(
        vec![
            spec_b(disk_b.clone(), false, true),
            spec_a(disk_a.clone(), false, false),
        ],
        vec![mount_b(), mount_a("ext4", BootstrapMountFlags::default())],
        BTreeMap::new(),
    );
    let mut wrong = make_config(vec![], vec![], BTreeMap::new());
    wrong.vm.checkpoint_restore.as_mut().unwrap().checkpoint_id = "different".into();
    assert!(UnkernelBackend::resolve_restore(&wrong).is_err());
    let request = wrong.vm.checkpoint_restore.as_mut().unwrap();
    request.checkpoint_id = checkpoint.checkpoint_id.clone();
    request.checkpoint_root = ObjectId::from_bytes(b"different root").unwrap().to_string();
    assert!(UnkernelBackend::resolve_restore(&wrong).is_err());

    let admitted = UnkernelBackend::resolve_restore(&reversed)
        .unwrap()
        .unwrap();
    let root_path = closure.join("checkpoint.json");
    fs::remove_file(&root_path).unwrap();
    fs::write(
        closure.join(UNKERNEL_CHECKPOINT_MANIFEST),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    assert!(UnkernelBackend::resolve_restore(&reversed).is_err());
    let plan = backend
        .translate_admitted(&reversed, &endpoints(), Some(&admitted))
        .unwrap();
    assert_eq!(plan.spec.restore_snapshot, Some(admitted.memory));
    assert_eq!(plan.spec.restore_memory_bytes, Some(6));
    assert_eq!(
        plan.spec.restore_memory_sha256.as_deref(),
        Some(memory.hex())
    );
    assert_eq!(plan.spec.disks[2].size_bytes, Some(16384));
    fs::write(root_path, checkpoint.to_canonical_bytes().unwrap()).unwrap();
    let plan = backend.translate(&reversed, &endpoints()).unwrap();
    assert_eq!(plan.root_guest_name.as_deref(), Some("wdb"));
    assert_eq!(
        plan.disk_guest_names.get("named_a").map(String::as_str),
        Some("wdc")
    );
    assert_eq!(
        plan.disk_guest_names.get("owned_b").map(String::as_str),
        Some("wdd")
    );
    assert_eq!(plan.spec.disks[2].guest_name, "wdc");
    assert_eq!(plan.spec.disks[2].path, disk_a);
    assert!(!plan.spec.disks[2].rebindable);
    assert_eq!(plan.spec.disks[3].guest_name, "wdd");
    assert_eq!(plan.spec.disks[3].path, disk_b);
    assert!(plan.spec.disks[3].rebindable);

    // 2. Relaxed unavailable external disk emits an unavailable ErrorBlockDevice placeholder.
    let relaxed = make_config(
        vec![spec_b(disk_b.clone(), false, true)],
        vec![mount_b()],
        BTreeMap::from([("named_a".into(), "/mnt/a".into())]),
    );
    let plan = backend.translate(&relaxed, &endpoints()).unwrap();
    assert_eq!(plan.spec.disks[2].guest_name, "wdc");
    assert!(plan.spec.disks[2].unavailable);
    assert_eq!(plan.spec.disks[2].format, UnkernelDiskFormat::Unavailable);
    assert_eq!(plan.spec.disks[2].size_bytes, Some(16384));
    assert!(plan.spec.disks[2].path.as_os_str().is_empty());
    assert!(!plan.spec.disks[2].rebindable);
    assert_eq!(plan.unavailable_disk_slots.len(), 1);
    assert_eq!(plan.unavailable_disk_slots[0].device_id, "named_a");
    assert_eq!(plan.unavailable_disk_slots[0].guest_path, "/mnt/a");
    assert_eq!(plan.spec.disks[3].guest_name, "wdd");
    assert!(!plan.spec.disks[3].unavailable);

    // 3. Mismatched capacity (smaller & larger), readonly, ownership, fstype, flags, extra, missing.
    let noexec_flags = BootstrapMountFlags {
        noexec: true,
        ..BootstrapMountFlags::default()
    };
    for (label, cfg) in [
        (
            "smaller capacity",
            make_config(
                vec![
                    spec_a(disk_small, false, false),
                    spec_b(disk_b.clone(), false, true),
                ],
                vec![mount_a("ext4", BootstrapMountFlags::default()), mount_b()],
                BTreeMap::new(),
            ),
        ),
        (
            "larger capacity",
            make_config(
                vec![
                    spec_a(disk_large, false, false),
                    spec_b(disk_b.clone(), false, true),
                ],
                vec![mount_a("ext4", BootstrapMountFlags::default()), mount_b()],
                BTreeMap::new(),
            ),
        ),
        (
            "readonly mismatch",
            make_config(
                vec![
                    spec_a(disk_a.clone(), true, false),
                    spec_b(disk_b.clone(), false, true),
                ],
                vec![mount_a("ext4", BootstrapMountFlags::default()), mount_b()],
                BTreeMap::new(),
            ),
        ),
        (
            "ownership mismatch",
            make_config(
                vec![
                    spec_a(disk_a.clone(), false, true),
                    spec_b(disk_b.clone(), false, true),
                ],
                vec![mount_a("ext4", BootstrapMountFlags::default()), mount_b()],
                BTreeMap::new(),
            ),
        ),
        (
            "fstype mismatch",
            make_config(
                vec![
                    spec_a(disk_a.clone(), false, false),
                    spec_b(disk_b.clone(), false, true),
                ],
                vec![mount_a("xfs", BootstrapMountFlags::default()), mount_b()],
                BTreeMap::new(),
            ),
        ),
        (
            "mount flags mismatch",
            make_config(
                vec![
                    spec_a(disk_a.clone(), false, false),
                    spec_b(disk_b.clone(), false, true),
                ],
                vec![mount_a("ext4", noexec_flags), mount_b()],
                BTreeMap::new(),
            ),
        ),
        (
            "missing required disk",
            make_config(
                vec![spec_b(disk_b.clone(), false, true)],
                vec![mount_b()],
                BTreeMap::new(),
            ),
        ),
        (
            "extra uncaptured disk",
            make_config(
                vec![
                    spec_a(disk_a.clone(), false, false),
                    spec_b(disk_b.clone(), false, true),
                    DiskMountSpec {
                        id: "extra_c".into(),
                        host: disk_a,
                        layers: Vec::new(),
                        guest: "/mnt/c".into(),
                        format: DiskImageFormat::Raw,
                        fstype: Some("ext4".into()),
                        readonly: false,
                        snapshot_owned: true,
                        lifecycle_owned: false,
                    },
                ],
                vec![mount_a("ext4", BootstrapMountFlags::default()), mount_b()],
                BTreeMap::new(),
            ),
        ),
    ] {
        let err = backend.translate(&cfg, &endpoints()).expect_err(label);
        assert!(!err.to_string().is_empty(), "{label} must return an error");
    }

    // 4. Raw snapshot restore (without checkpoint manifest) refuses additional disks.
    let mut raw_restore_cfg = minimal_config(dir.path());
    raw_restore_cfg.vm.rootfs_vmdk = Some(lower.clone());
    raw_restore_cfg.vm.rootfs_upper = Some(upper.clone());
    raw_restore_cfg.vm.disks = vec![spec_b(disk_b.clone(), false, true)];
    let mut raw_endpoints = endpoints();
    raw_endpoints.restore_snapshot = Some(closure.join(UNKERNEL_CHECKPOINT_MEMORY));
    let err = backend
        .translate(&raw_restore_cfg, &raw_endpoints)
        .expect_err("raw restore with extra disks must fail");
    assert!(err.to_string().contains("checkpoint manifest"));

    // The memory object can have the expected size but the wrong contents.
    fs::write(store.object_path(&memory), b"edited").unwrap();
    let err = backend
        .translate(&reversed, &endpoints())
        .expect_err("tampered memory");
    assert!(err.to_string().contains("digest mismatch"));
    fs::write(store.object_path(&memory), b"memory").unwrap();

    // 5. Tampered execution_state object fails digest verification against checkpoint.json.
    fs::write(
        store.object_path(&exec_id),
        r#"{"backend":"wasm","version":1,"checkpoint_id":"tampered","memory_file":"memory.snap","memory_bytes":6,"cpus":1,"memory_mib":256,"disks":[]}"#,
    )
    .unwrap();
    let err = backend
        .translate(&reversed, &endpoints())
        .expect_err("tampered execution_state object must fail digest verification");
    assert!(err.to_string().contains("digest mismatch"));
}

#[test]
fn env_restore_validates_directory_topology_and_rejects_raw_with_extra_disks() {
    const CHILD_GUARD: &str = "MSB_TEST_ENV_RESTORE_CHILD";
    if env::var_os(CHILD_GUARD).is_none() {
        let exe = env::current_exe().unwrap();
        let status = Command::new(exe)
            .args([
                "--exact",
                "runner::backend::unkernel::tests::env_restore_validates_directory_topology_and_rejects_raw_with_extra_disks",
                "--test-threads=1",
            ])
            .env(CHILD_GUARD, "1")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "isolated env-restore test subprocess failed"
        );
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let lower = dir.path().join("lower.vmdk");
    let upper = dir.path().join("upper.ext4");
    let extra = dir.path().join("extra.raw");
    let raw_snap = dir.path().join("raw.snap");
    fs::write(&lower, vec![0u8; 4096]).unwrap();
    fs::write(&upper, vec![0u8; 4096]).unwrap();
    fs::write(&extra, vec![0u8; 16384]).unwrap();
    fs::write(&raw_snap, b"raw-memory").unwrap();

    let mut cfg = minimal_config(dir.path());
    cfg.vm.rootfs_vmdk = Some(lower);
    cfg.vm.rootfs_upper = Some(upper);
    cfg.vm.mounts.clear();
    cfg.vm.file_mounts.clear();
    cfg.vm.disks = vec![DiskMountSpec {
        id: "extra".into(),
        host: extra,
        layers: Vec::new(),
        guest: "/mnt/extra".into(),
        format: DiskImageFormat::Raw,
        fstype: Some("ext4".into()),
        readonly: false,
        snapshot_owned: true,
        lifecycle_owned: false,
    }];
    cfg.vm.bootstrap = GuestBootstrap {
        disk_mounts: vec![BootstrapDiskMount {
            id: "extra".into(),
            guest_path: "/mnt/extra".into(),
            fstype: Some("ext4".into()),
            flags: BootstrapMountFlags::default(),
        }],
        ..GuestBootstrap::default()
    };

    let backend = UnkernelBackend::new();
    // SAFETY: isolated single-threaded child test process.
    unsafe { env::set_var(ENV_UNKERNEL_RESTORE, &raw_snap) };
    let err = backend
        .translate(&cfg, &endpoints())
        .expect_err("MSB_WASM_RESTORE raw file with extra disks must fail");
    assert!(err.to_string().contains("checkpoint manifest"));

    let cp_dir = dir.path().join("cp");
    fs::create_dir_all(&cp_dir).unwrap();
    fs::write(cp_dir.join(UNKERNEL_CHECKPOINT_MEMORY), b"memory").unwrap();
    let manifest = UnkernelCheckpointManifest {
        backend: AGENT_BACKEND_WASM.into(),
        version: 1,
        checkpoint_id: "cp-env".into(),
        memory_file: UNKERNEL_CHECKPOINT_MEMORY.into(),
        memory_bytes: 6,
        cpus: 1,
        memory_mib: 256,
        live_cpus: None,
        live_memory_mib: None,
        actual_cpus: None,
        actual_memory_mib: None,
        workload_frozen: true,
        freeze_attempt: Some("cp-env".into()),
        disks: vec![UnkernelDiskTopologyEntry {
            device_id: "extra".into(),
            guest_name: "wdc".into(),
            guest_path: "/mnt/extra".into(),
            capacity_bytes: 8192,
            readonly: false,
            lifecycle_owned: false,
            fstype: Some("ext4".into()),
            mount_flags: BootstrapMountFlags::default(),
        }],
    };
    fs::write(
        cp_dir.join(UNKERNEL_CHECKPOINT_MANIFEST),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    // SAFETY: isolated single-threaded child test process.
    unsafe { env::set_var(ENV_UNKERNEL_RESTORE, &cp_dir) };
    let err = backend
        .translate(&cfg, &endpoints())
        .expect_err("MSB_WASM_RESTORE dir must reject mismatched disk capacity");
    assert!(err.to_string().contains("virtual capacity"));
    // SAFETY: isolated single-threaded child test process.
    unsafe { env::remove_var(ENV_UNKERNEL_RESTORE) };
}
