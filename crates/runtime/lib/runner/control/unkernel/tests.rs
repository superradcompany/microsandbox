//! Unit tests for the `unkernel` host control handler.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use microsandbox_filesystem::OwnedDirectorySnapshot;
use microsandbox_image::checkpoint::{
    CaptureIntent, CheckpointManifest, LocalObjectStore, ResourceDescriptor, ResourceTreatment,
};
use microsandbox_image::snapshot::{OwnedMountSnapshot, OwnedVolumeData};
use microsandbox_protocol::bootstrap::{BootstrapDiskMount, BootstrapMountFlags, GuestBootstrap};
use microsandbox_protocol::codec;
use microsandbox_protocol::control::{
    BranchCreate, CheckpointCaptureIntent, CheckpointCreate, ControlOperation,
    DiskCheckpointCreate, DiskCompact, Pause, RootDiskGrow,
};
use microsandbox_protocol::core::{
    CoreError, CoreErrorKind, Ready, WorkloadFailure, WorkloadFailureDisposition, WorkloadFreeze,
    WorkloadFrozen, WorkloadThaw, WorkloadThawed, WorkloadTransportCredit,
};
use microsandbox_protocol::message::{Message, MessageType};
use microsandbox_protocol::resize::ResizeRequest;
use microsandbox_protocol::restore_transport::{ActiveHostShareRefs, GuestFrozen, GuestReady};
use microsandbox_types::snapshot::disk::DiskGenerationManifest;
use microsandbox_types::{
    DiskCompactionTarget, GuestFlush, HostPermissions, OwnedVolumeStorage, StatVirtualization,
    VolumeMount,
};
use msb_krun::DiskImageFormat;
use serde_json::{Value, json};
use tokio::runtime::{Builder, Runtime};

use super::handler::{
    UnkernelControlConfig, UnkernelControlHandler, UnkernelDiskAuthority, UnkernelExternalDisk,
    UnkernelOwnedVolume, UnkernelOwnedVolumeSource,
};
use crate::backend::{
    UNKERNEL_CHECKPOINT_MANIFEST, UNKERNEL_CHECKPOINT_MEMORY, UnkernelCheckpointManifest,
    UnkernelDiskFormat, UnkernelDiskLayerSpec, UnkernelDiskSpec,
};
use crate::checkpoint::{
    LocalBranchState, RuntimeOwnedAdditionalDisk, load_runtime_owned_disk_chain,
    root_disk_generation,
};
use crate::runner::control::handler::{Handler, Reply};
use crate::runner::workload_control::WorkloadControl;
use crate::vm::DiskMountSpec;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn test_config(
    vcpus: u8,
    max_vcpus: u8,
    memory_mib: u32,
    max_memory_mib: u32,
    runtime_boot_id: &str,
    checkpoints_dir: PathBuf,
) -> UnkernelControlConfig {
    UnkernelControlConfig {
        boot_vcpus: vcpus,
        max_vcpus,
        target_vcpus: vcpus,
        actual_vcpus: vcpus,
        boot_memory_mib: memory_mib,
        max_memory_mib,
        target_memory_mib: memory_mib,
        actual_memory_mib: memory_mib,
        shared_memory_limit_bytes: Arc::new(AtomicU64::new(u64::from(memory_mib) << 20)),
        runtime_boot_id: runtime_boot_id.into(),
        checkpoints_dir,
        worker_control_sock: None,
        worker_pid: Arc::new(AtomicU32::new(0)),
        capture_authority: None,
        disk_authority: None,
        workload_control: None,
        branch_resources: Vec::new(),
        #[cfg(feature = "net")]
        secrets: None,
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn unavailable_export_is_retained_without_claiming_complete_writeback() {
    let missing = ResourceDescriptor {
        id: "virtio:26:virtio_fs2".into(),
        kind: "virtiofs".into(),
        treatment: ResourceTreatment::Reconnect,
        binding: BTreeMap::from([
            ("role".into(), "external_bind".into()),
            ("guest_tag".into(), "missing".into()),
            ("unavailable".into(), "true".into()),
            ("lifecycle_owned".into(), "false".into()),
        ]),
    };
    let mut cfg = test_config(1, 1, 256, 256, "boot-missing", PathBuf::new());
    cfg.branch_resources = vec![missing.clone()];
    let handler = UnkernelControlHandler::new(cfg);

    assert!(handler.available_mount_tags().next().is_none());
    assert!(
        handler
            .freeze_guest("required", true, false)
            .is_err_and(|err| err.contains("unavailable"))
    );
    for synced in [false, true] {
        let resources = handler.captured_resources(synced);
        assert_eq!(resources[0], missing);
        let agent = &resources[1].binding;
        assert_eq!(agent["external_mounts_synced"], "false");
        assert_eq!(agent["available_mounts_synced"], synced.to_string());
    }
}

#[test]
fn pause_and_resume_toggle_worker_state_idempotently() {
    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(2, 4, 256, 512, "boot-test-1", dir.path().to_path_buf());
    cfg.worker_pid = Arc::new(AtomicU32::new(child.id()));
    let handler = UnkernelControlHandler::new(cfg);

    assert!(handler.runtime_capabilities().pause_resume);

    // Initial state: running.
    match handler.handle(ControlOperation::PauseState, 2).framed {
        Reply::Pause(state) => assert!(!state.paused),
        _ => panic!("expected PauseState reply"),
    }

    // Pause twice (idempotent).
    for _ in 0..2 {
        match handler
            .handle(ControlOperation::Pause(Pause { guest_flush: None }), 2)
            .framed
        {
            Reply::Pause(state) => assert!(state.paused),
            _ => panic!("expected Pause reply"),
        }
    }

    // An idempotent pause must not manufacture writeback evidence.
    let required = Pause {
        guest_flush: Some(GuestFlush::Required),
    };
    assert!(matches!(
        handler.handle_pause(required).framed,
        Reply::Error(_)
    ));
    assert!(matches!(handler.handle_pause_state().framed, Reply::Pause(state) if state.paused));

    // Resume twice (idempotent).
    for _ in 0..2 {
        match handler.handle(ControlOperation::Resume, 2).framed {
            Reply::Pause(state) => assert!(!state.paused),
            _ => panic!("expected Resume reply"),
        }
    }

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn disk_checkpoint_grow_compact_and_branch_work_over_worker_control_ipc() {
    let dir = tempfile::tempdir().unwrap();
    let sandboxes_dir = dir.path().join("sandboxes");
    let runtime_dir = sandboxes_dir.join("parent-sbx").join("runtime");
    let checkpoints_dir = sandboxes_dir.join("parent-sbx").join("checkpoints");
    let branch_cache_dir = dir.path().join("branch-cache");
    let child_dir = sandboxes_dir.join("child-sbx");
    fs::create_dir_all(&runtime_dir).unwrap();
    fs::create_dir_all(&checkpoints_dir).unwrap();
    fs::create_dir_all(&branch_cache_dir).unwrap();
    fs::create_dir_all(&child_dir).unwrap();
    fs::write(child_dir.join(".branch-reservation"), "branch-1").unwrap();

    // Create a 128 KiB raw base root disk.
    let base_raw = runtime_dir.join("root.raw");
    fs::write(&base_raw, vec![0x42u8; 131_072]).unwrap();

    // Spawn a mock worker-control.sock handling flush_disks, rebind_disk, and snapshot.
    let sock_path = dir.path().join("worker-control.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let server_stop = Arc::clone(&stop_flag);
    let refreshes = Arc::new(AtomicU32::new(0));
    let worker_refreshes = Arc::clone(&refreshes);
    let server_thread = std::thread::spawn(move || {
        for stream in listener.incoming() {
            if server_stop.load(Ordering::Acquire) {
                break;
            }
            let Ok(stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            let resp = match req.get("op").and_then(|v| v.as_str()) {
                Some("rebind_disk") => {
                    worker_refreshes.fetch_add(1, Ordering::Relaxed);
                    json!({ "ok": true, "size": 196_608 })
                }
                Some("flush_disks" | "resize_preflight") => json!({ "ok": true, "count": 1 }),
                Some("stage_disk") => {
                    let path = req["spec"]["path"].as_str().unwrap();
                    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                    json!({ "ok": true, "size": size, "held": true })
                }
                Some("hold_snapshot") => {
                    let out = req["path"].as_str().unwrap();
                    fs::write(out, b"MOCK_UNKERNEL_SNAPSHOT").unwrap();
                    json!({ "ok": true, "bytes": 22, "held": true })
                }
                _ => json!({ "ok": false, "error": "unknown" }),
            };
            let mut w = stream;
            let _ = writeln!(w, "{resp}");
            if resp["held"] == true {
                std::thread::spawn(move || {
                    let mut action = String::new();
                    reader.read_line(&mut action).unwrap();
                    assert_eq!(action.trim(), "commit");
                    writeln!(w, r#"{{"ok":true}}"#).unwrap();
                });
            }
        }
    });

    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let disk_authority = UnkernelDiskAuthority {
        sandboxes_dir: sandboxes_dir.clone(),
        source_name: "parent-sbx".into(),
        runtime_dir: runtime_dir.clone(),
        agent_sock: None,
        launch_base: Some(base_raw.clone()),
        tokio_handle: rt.handle().clone(),
        root_guest_name: Some("wda".into()),
        disks: Mutex::new(vec![UnkernelDiskSpec {
            guest_name: "wda".into(),
            path: base_raw.clone(),
            format: UnkernelDiskFormat::Raw,
            readonly: false,
            layers: Vec::new(),
            unavailable: false,
            size_bytes: None,
            rebindable: true,
        }]),
        owned_mounts: Vec::new(),
        owned_volumes: Vec::new(),
        external_disks: Mutex::new(Vec::new()),
        unmanaged_disks: Vec::new(),
        unavailable_disks: Vec::new(),
        generation: AtomicU64::new(0),
    };

    let mut cfg = test_config(2, 2, 256, 256, "boot-test-2", checkpoints_dir);
    cfg.worker_control_sock = Some(sock_path.clone());
    cfg.worker_pid = Arc::new(AtomicU32::new(std::process::id()));
    cfg.disk_authority = Some(disk_authority);
    let handler = UnkernelControlHandler::new(cfg);

    let caps = handler.runtime_capabilities();
    assert!(caps.disk_checkpoint_create);
    assert!(caps.branch_create);
    assert!(caps.root_disk_grow);
    assert!(caps.disk_compact);
    assert!(caps.disk_compact_owned);
    assert!(caps.guest_flush_policy);

    // The initial flat disk has no explicit chain. Its first growth must still
    // persist a usable journal before any snapshot supplies a layered spec.
    let grown = handler.handle_root_disk_grow(RootDiskGrow {
        size_bytes: 196_608,
    });
    assert!(matches!(grown.framed, Reply::RootDisk(_)));
    assert_eq!(fs::metadata(&base_raw).unwrap().len(), 196_608);
    assert_eq!(root_disk_generation(&runtime_dir).unwrap(), 0);

    let retry = handler.handle_root_disk_grow(RootDiskGrow {
        size_bytes: 196_608,
    });
    assert!(matches!(retry.framed, Reply::RootDisk(_)));
    assert_eq!(refreshes.load(Ordering::Relaxed), 1);

    // 1. Three disk checkpoints -> creates a 4-layer chain (raw -> qcow2 -> qcow2 -> qcow2).
    for id in ["disk-cp-1", "disk-cp-2", "disk-cp-3"] {
        match handler
            .handle(
                ControlOperation::DiskCheckpointCreate(DiskCheckpointCreate {
                    retain_configuration: None,
                    retain_configuration_block_capacity: None,
                    retain_configuration_exec_limits: None,
                    retain_configuration_freeze_resources: None,
                    retain_configuration_storage: None,
                    guest_flush: Some(GuestFlush::Skip),
                    checkpoint_id: id.into(),
                }),
                2,
            )
            .framed
        {
            Reply::DiskCheckpoint(state) => {
                assert_eq!(state.checkpoint_id, id);
                assert!(state.path.join("disk-generation.json").is_file());
            }
            Reply::Error(err) => panic!("disk checkpoint {id} failed: {err:?}"),
            _ => panic!("unexpected reply"),
        }
    }

    assert_eq!(root_disk_generation(&runtime_dir).unwrap(), 3);

    // 2. Grow root disk from 192 KiB -> 256 KiB via live qcow2 overlay + kwblk capacity notify.
    match handler
        .handle(
            ControlOperation::RootDiskGrow(RootDiskGrow {
                size_bytes: 262_144,
            }),
            2,
        )
        .framed
    {
        Reply::RootDisk(state) => {
            assert_eq!(state.device_bytes, 262_144);
            assert_eq!(state.filesystem_bytes, 262_144);
        }
        Reply::Error(err) => panic!("root disk grow failed: {err:?}"),
        _ => panic!("expected RootDisk reply"),
    }

    // 3. Dry-run compaction reports 5 input layers -> 2 output layers (4 sealed -> 1).
    match handler
        .handle(
            ControlOperation::DiskCompact(DiskCompact {
                target: DiskCompactionTarget::Root,
                layers: None,
                dry_run: true,
            }),
            2,
        )
        .framed
    {
        Reply::DiskCompact(res) => {
            assert!(res.dry_run);
            assert_eq!(res.input_layers, 5);
            assert_eq!(res.selected_layers, 4);
            assert_eq!(res.output_layers, 2);
        }
        Reply::Error(err) => panic!("dry-run compact failed: {err:?}"),
        _ => panic!("unexpected reply"),
    }

    // The first retained sealed layer is also linked into the third snapshot.
    let shared = runtime_dir.join("unkernel-root-gen-2.qcow2");
    let before = fs::read(&shared).unwrap();
    let snapshot_link = dir.path().join("sealed.qcow2");
    fs::hard_link(&shared, &snapshot_link).unwrap();

    let partial = handler.handle_disk_compact(DiskCompact {
        target: DiskCompactionTarget::Root,
        layers: Some(2),
        dry_run: false,
    });
    assert!(matches!(partial.framed, Reply::DiskCompact(ref result) if result.output_layers == 4));
    assert_eq!(fs::read(snapshot_link).unwrap(), before);

    // 4. Merge the remaining sealed layers into one base below the writable head.
    match handler
        .handle(
            ControlOperation::DiskCompact(DiskCompact {
                target: DiskCompactionTarget::Root,
                layers: None,
                dry_run: false,
            }),
            2,
        )
        .framed
    {
        Reply::DiskCompact(res) => {
            assert!(!res.dry_run);
            assert_eq!(res.input_layers, 4);
            assert_eq!(res.selected_layers, 3);
            assert_eq!(res.output_layers, 2);
            assert!(res.materialized_bytes > 0);
        }
        Reply::Error(err) => panic!("live compact failed: {err:?}"),
        _ => panic!("unexpected reply"),
    }

    // 5. Direct local branch stages canonical `.branch-restore` (`branch.json`, sealed layers,
    //    `unkernel-checkpoint.json`, `unkernel-memory.bin`) matching `LocalBranchState::open`.
    match handler
        .handle(
            ControlOperation::BranchCreate(BranchCreate {
                guest_flush: None,
                record_integrity: false,
                branch_id: "branch-1".into(),
                child_name: "child-sbx".into(),
                memory_cache_dir: branch_cache_dir.clone(),
            }),
            2,
        )
        .framed
    {
        Reply::Branch(res) => {
            assert_eq!(res.path, child_dir.join(".branch-restore"));
            assert!(res.path.join(UNKERNEL_CHECKPOINT_MANIFEST).is_file());
            assert!(res.path.join(UNKERNEL_CHECKPOINT_MEMORY).is_file());
            let state = LocalBranchState::open(&res.path).expect("open LocalBranchState");
            assert_eq!(state.id, "branch-1");
            assert_eq!(state.disks.len(), 1);
            assert_eq!(state.disks[0].device_id, "vda");
            let _pinned = state.memory.pin().expect("pin branch memory");
        }
        Reply::Error(err) => panic!("branch create failed: {err:?}"),
        _ => panic!("unexpected reply"),
    }

    stop_flag.store(true, Ordering::Release);
    let _ = UnixStream::connect(&sock_path);
    let _ = server_thread.join();
}

#[test]
fn soft_live_cpu_and_memory_scaling_tracks_operations_and_updates_metrics_limit() {
    let dir = tempfile::tempdir().unwrap();
    let shared_limit = Arc::new(AtomicU64::new(256 << 20));
    let mut cfg = test_config(2, 4, 256, 1024, "boot-resize-1", dir.path().to_path_buf());
    cfg.shared_memory_limit_bytes = Arc::clone(&shared_limit);
    cfg.worker_pid = Arc::new(AtomicU32::new(std::process::id()));
    let handler = UnkernelControlHandler::new(cfg);

    let caps = handler.runtime_capabilities();
    assert!(caps.resize_operations);
    assert!(caps.cpu_resize);
    assert!(caps.memory_resize);

    // Hello discovers runtime_boot_id and paired_targets.
    let hello = handler.handle_resize(ResizeRequest::Hello).unwrap();
    assert_eq!(hello.tracking.runtime_boot_id, "boot-resize-1");
    assert!(hello.tracking.paired_targets);
    assert!(hello.operations.is_empty());

    // ApplyPair updates both CPU and memory targets atomically and updates metrics limit.
    let paired = handler
        .handle_resize(ResizeRequest::ApplyPair {
            runtime_boot_id: "boot-resize-1".into(),
            online: 4,
            total_mib: 768,
        })
        .unwrap();
    assert_eq!(paired.operations.len(), 2);
    assert_eq!(shared_limit.load(Ordering::Acquire), 768 << 20);
    assert_eq!(handler.cpu_state().actual_online, 4);
    assert_eq!(handler.memory_state().current_mib, 768);

    // Out-of-range targets reject atomically without mutating state.
    assert!(
        handler
            .handle_resize(ResizeRequest::ApplyPair {
                runtime_boot_id: "boot-resize-1".into(),
                online: 2,
                total_mib: 2048,
            })
            .is_err()
    );
    assert_eq!(handler.cpu_state().actual_online, 4);
    assert_eq!(handler.memory_state().current_mib, 768);

    // Read & Current retrieve retained operations.
    let read = handler
        .handle_resize(ResizeRequest::Read {
            runtime_boot_id: "boot-resize-1".into(),
            id: paired.operations[0].id.clone(),
        })
        .unwrap();
    assert_eq!(read.operations.len(), 1);
    let current = handler
        .handle_resize(ResizeRequest::Current {
            runtime_boot_id: "boot-resize-1".into(),
        })
        .unwrap();
    assert_eq!(current.operations.len(), 2);
}

#[test]
fn owned_directory_and_disk_volumes_capture_in_disk_full_and_branch_checkpoints() {
    let dir = tempfile::tempdir().unwrap();
    let sandboxes_dir = dir.path().join("sandboxes");
    let source_dir = sandboxes_dir.join("src-sbx");
    let runtime_dir = source_dir.join("runtime");
    let checkpoints_dir = source_dir.join("checkpoints");
    let child_dir = sandboxes_dir.join("child-sbx");
    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(runtime_dir.join("host-state")).unwrap();
    fs::create_dir_all(&checkpoints_dir).unwrap();
    fs::create_dir_all(&child_dir).unwrap();
    fs::write(child_dir.join(".branch-reservation"), "branch-owned-1").unwrap();

    // Create writable root raw disk.
    let root_raw = runtime_dir.join("upper.raw");
    fs::write(&root_raw, vec![0u8; 64 * 1024]).unwrap();

    // Create owned directory volume + owned disk volume following sandbox layout.
    let owned_dir_mount = VolumeMount::Owned {
        guest: "/data-dir".into(),
        options: Default::default(),
        storage: OwnedVolumeStorage::Directory { quota_mib: None },
        stat_virtualization: StatVirtualization::Strict,
        host_permissions: HostPermissions::Private,
    };
    let owned_dir_id = microsandbox_types::owned_volume_mount_id("/data-dir");
    let owned_dir_host = source_dir.join("owned-volumes").join(&owned_dir_id);
    fs::create_dir_all(&owned_dir_host).unwrap();
    fs::write(owned_dir_host.join("note.txt"), b"owned-dir-payload").unwrap();

    let owned_disk_mount = VolumeMount::Owned {
        guest: "/data-disk".into(),
        options: Default::default(),
        storage: OwnedVolumeStorage::Disk { capacity_mib: 1 },
        stat_virtualization: StatVirtualization::Strict,
        host_permissions: HostPermissions::Private,
    };
    let owned_disk_id = microsandbox_types::owned_volume_mount_id("/data-disk");
    let owned_disk_dir = source_dir.join("owned-volumes").join(&owned_disk_id);
    fs::create_dir_all(&owned_disk_dir).unwrap();
    let owned_disk_raw = owned_disk_dir.join("disk.raw");
    fs::write(&owned_disk_raw, vec![0x5au8; 1024 * 1024]).unwrap();

    // Mock worker control socket accepting flush_disks, snapshot, and rebind_disk.
    let worker_sock = dir.path().join("worker-control.sock");
    let listener = UnixListener::bind(&worker_sock).unwrap();
    let reject_owned = Arc::new(AtomicBool::new(false));
    let reject_owned_bg = Arc::clone(&reject_owned);
    let _server = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let req: Value = serde_json::from_str(&line).unwrap();
            let mut out = stream;
            match req["op"].as_str().unwrap_or("") {
                "flush_disks" => {
                    let _ = writeln!(out, r#"{{"ok":true}}"#);
                }
                "hold_snapshot" => {
                    let out_path = PathBuf::from(req["path"].as_str().unwrap());
                    fs::write(&out_path, b"fake-unkernel-ram").unwrap();
                    let _ = writeln!(out, r#"{{"ok":true,"held":true,"bytes":17}}"#);
                }
                "stage_disk" => {
                    if req["guest_name"] == "wdb" && reject_owned_bg.swap(false, Ordering::AcqRel) {
                        writeln!(out, r#"{{"ok":false,"error":"owned rebind rejected"}}"#).unwrap();
                        continue;
                    }
                    let _ = writeln!(out, r#"{{"ok":true,"held":true,"size":65536}}"#);
                }
                other => {
                    let _ = writeln!(out, r#"{{"ok":false,"error":"unexpected {other}"}}"#);
                }
            }
            if req["op"] == "hold_snapshot" || req["op"] == "stage_disk" {
                std::thread::spawn(move || {
                    let mut action = String::new();
                    reader.read_line(&mut action).unwrap();
                    assert_eq!(action.trim(), "commit");
                    writeln!(out, r#"{{"ok":true}}"#).unwrap();
                });
            }
        }
    });

    let rt = Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let disk_auth = UnkernelDiskAuthority {
        sandboxes_dir: sandboxes_dir.clone(),
        source_name: "src-sbx".into(),
        runtime_dir: runtime_dir.clone(),
        agent_sock: None,
        launch_base: Some(root_raw.clone()),
        tokio_handle: rt.handle().clone(),
        root_guest_name: Some("wda".into()),
        disks: Mutex::new(vec![
            UnkernelDiskSpec {
                guest_name: "wda".into(),
                path: root_raw.clone(),
                format: UnkernelDiskFormat::Raw,
                readonly: false,
                layers: vec![UnkernelDiskLayerSpec {
                    path: root_raw,
                    format: UnkernelDiskFormat::Raw,
                }],
                unavailable: false,
                size_bytes: None,
                rebindable: true,
            },
            UnkernelDiskSpec {
                guest_name: "wdb".into(),
                path: owned_disk_raw.clone(),
                format: UnkernelDiskFormat::Raw,
                readonly: false,
                layers: vec![UnkernelDiskLayerSpec {
                    path: owned_disk_raw.clone(),
                    format: UnkernelDiskFormat::Raw,
                }],
                unavailable: false,
                size_bytes: None,
                rebindable: true,
            },
        ]),
        owned_mounts: vec![("/data-disk".into(), "wdb".into())],
        owned_volumes: vec![
            UnkernelOwnedVolume {
                mount_id: owned_dir_id.clone(),
                mount: OwnedMountSnapshot::from_mount(&owned_dir_mount).unwrap(),
                source: UnkernelOwnedVolumeSource::Directory {
                    host_path: owned_dir_host,
                },
            },
            UnkernelOwnedVolume {
                mount_id: owned_disk_id.clone(),
                mount: OwnedMountSnapshot::from_mount(&owned_disk_mount).unwrap(),
                source: UnkernelOwnedVolumeSource::Disk {
                    guest_name: "wdb".into(),
                    source_path: owned_disk_raw,
                    readonly: false,
                },
            },
        ],
        external_disks: Mutex::new(Vec::new()),
        unmanaged_disks: Vec::new(),
        unavailable_disks: Vec::new(),
        generation: AtomicU64::new(0),
    };

    // Exercise the real freeze/thaw path with an agent that can withhold
    // writeback evidence, as older agents do for 9P.
    let workload = WorkloadControl::new();
    workload.install_ready(
        14,
        GuestReady {
            p9_resume_version: Some(1),
            ..Default::default()
        },
        false,
    );
    let guest = Arc::clone(&workload);
    let mut writes = guest.start();
    let expected_tag = owned_dir_id.clone();
    rt.spawn(async move {
        loop {
            let changed = guest.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            guest.park(false);
            tokio::select! {
                _ = changed => continue,
                write = writes.recv() => {
                    let Some(write) = write else { break };
                    let request = codec::decode_message_frame(&write.0).unwrap();
                    let response = match request.t {
                        MessageType::WorkloadFreeze => {
                            let freeze = request.payload::<WorkloadFreeze>().unwrap();
                            assert_eq!(freeze.external_mount_tags, [expected_tag.as_str()]);
                            let is_old_agent = freeze.attempt_id == "old-agent";
                            Message::with_payload(
                                MessageType::WorkloadFrozen,
                                request.id,
                                &GuestFrozen {
                                    frozen: WorkloadFrozen {
                                        external_mounts_synced: !is_old_agent,
                                        attempt_id: freeze.attempt_id,
                                        guest_bulk_bytes_target: 0,
                                        input_credit: Default::default(),
                                    },
                                    frozen_resources: None,
                                    active_host_shares: (!is_old_agent)
                                        .then(ActiveHostShareRefs::default),
                                },
                            )
                        }
                        MessageType::WorkloadThaw => Message::with_payload(
                            MessageType::WorkloadThawed,
                            request.id,
                            &WorkloadThawed {
                                attempt_id: request.payload::<WorkloadThaw>().unwrap().attempt_id,
                            },
                        ),
                        _ => panic!("unexpected guest request"),
                    };
                    guest.reply(response.unwrap()).unwrap();
                }
            }
        }
    });

    let mut cfg = test_config(1, 2, 256, 512, "boot-owned-1", checkpoints_dir);
    cfg.worker_control_sock = Some(worker_sock);
    cfg.worker_pid = Arc::new(AtomicU32::new(std::process::id()));
    cfg.disk_authority = Some(disk_auth);
    cfg.workload_control = Some(Arc::clone(&workload));
    let handler = UnkernelControlHandler::new(cfg);

    // 1. Disk checkpoint captures both owned directory + owned disk volumes.
    match handler
        .handle(
            ControlOperation::DiskCheckpointCreate(DiskCheckpointCreate {
                retain_configuration: None,
                retain_configuration_block_capacity: None,
                retain_configuration_exec_limits: None,
                retain_configuration_freeze_resources: None,
                retain_configuration_storage: None,
                guest_flush: Some(GuestFlush::Skip),
                checkpoint_id: "owned-disk-cp".into(),
            }),
            2,
        )
        .framed
    {
        Reply::DiskCheckpoint(state) => {
            assert_eq!(state.owned_volumes.len(), 2);
            assert!(matches!(
                state.owned_volumes[0].data,
                OwnedVolumeData::Directory { .. }
            ));
            assert!(matches!(
                state.owned_volumes[1].data,
                OwnedVolumeData::Disk { .. }
            ));
            let opened =
                OwnedDirectorySnapshot::open(&state.path.join("owned").join(&owned_dir_id))
                    .expect("owned directory snapshot should verify cleanly");
            assert_eq!(opened.payloads().len(), 1);
        }
        Reply::Error(err) => panic!("expected DiskCheckpoint, got error: {err:?}"),
        _ => panic!("expected DiskCheckpoint"),
    }

    // Reject the replacement before publication. The source journal and
    // directory must still describe exactly the previous writable chain.
    let journal = source_dir
        .join("owned-disks")
        .join(&owned_disk_id)
        .join("disk.json");
    let before = fs::read(&journal).unwrap();
    let files = || fs::read_dir(&owned_disk_dir).unwrap().count();
    let before_count = files();
    reject_owned.store(true, Ordering::Release);
    let failed = handler.handle_disk_checkpoint_create(DiskCheckpointCreate {
        checkpoint_id: "rejected".into(),
        guest_flush: Some(GuestFlush::Skip),
        retain_configuration: None,
        retain_configuration_block_capacity: None,
        retain_configuration_exec_limits: None,
        retain_configuration_freeze_resources: None,
        retain_configuration_storage: None,
    });
    assert!(matches!(failed.framed, Reply::Error(_)));
    assert!(!reject_owned.load(Ordering::Acquire));
    assert_eq!(fs::read(&journal).unwrap(), before);
    assert_eq!(files(), before_count);
    assert!(!source_dir.join("checkpoints/rejected").exists());

    let refused = handler.capture_live(
        handler.worker_client.as_ref().unwrap(),
        "old-agent",
        dir.path(),
        Some(&dir.path().join("old-memory")),
        None,
        false,
    );
    assert!(refused.is_err_and(|err| err.contains("active-reference evidence")));
    assert!(!dir.path().join("old-memory").exists());
    assert!(!workload.gated());

    // 2. Full checkpoint captures both owned volumes in CheckpointManifest.
    match handler
        .handle(
            ControlOperation::CheckpointCreate(CheckpointCreate {
                intent: CheckpointCaptureIntent::FullSnapshot,
                retain_configuration: None,
                retain_configuration_block_capacity: None,
                retain_configuration_exec_limits: None,
                retain_configuration_freeze_resources: None,
                retain_configuration_storage: None,
                guest_flush: None,
                record_integrity: false,
                checkpoint_id: "owned-full-cp".into(),
            }),
            2,
        )
        .framed
    {
        Reply::Checkpoint(res) => {
            let cp = res.checkpoint.expect("checkpoint state");
            let manifest: CheckpointManifest =
                serde_json::from_slice(&fs::read(cp.path.join("checkpoint.json")).unwrap())
                    .unwrap();
            assert_eq!(manifest.owned_volumes.len(), 2);
            assert_eq!(manifest.disks.len(), 2); // root + owned disk
            let store = LocalObjectStore::open(&cp.path).unwrap();
            let root_bytes = fs::read(store.object_path(&manifest.disks[0])).unwrap();
            let root_manifest: DiskGenerationManifest =
                serde_json::from_slice(&root_bytes).unwrap();
            assert!(
                root_manifest
                    .layers
                    .iter()
                    .all(|layer| layer.integrity_root.is_none()),
                "record_integrity: false must not hash root disk layers"
            );
        }
        Reply::Error(err) => panic!("expected Checkpoint, got error: {err:?}"),
        _ => panic!("expected Checkpoint"),
    }

    // Full checkpoint with `record_integrity: true` hashes every root disk layer.
    match handler
        .handle(
            ControlOperation::CheckpointCreate(CheckpointCreate {
                intent: CheckpointCaptureIntent::FullSnapshot,
                retain_configuration: None,
                retain_configuration_block_capacity: None,
                retain_configuration_exec_limits: None,
                retain_configuration_freeze_resources: None,
                retain_configuration_storage: None,
                guest_flush: None,
                record_integrity: true,
                checkpoint_id: "owned-full-integrity".into(),
            }),
            2,
        )
        .framed
    {
        Reply::Checkpoint(res) => {
            let cp = res.checkpoint.expect("checkpoint state");
            let manifest: CheckpointManifest =
                serde_json::from_slice(&fs::read(cp.path.join("checkpoint.json")).unwrap())
                    .unwrap();
            let store = LocalObjectStore::open(&cp.path).unwrap();
            let root_bytes = fs::read(store.object_path(&manifest.disks[0])).unwrap();
            let root_manifest: DiskGenerationManifest =
                serde_json::from_slice(&root_bytes).unwrap();
            assert!(
                root_manifest
                    .layers
                    .iter()
                    .all(|layer| layer.integrity_root.is_some()),
                "record_integrity: true must record BLAKE3 integrity roots"
            );
        }
        Reply::Error(err) => panic!("expected Checkpoint, got error: {err:?}"),
        _ => panic!("expected Checkpoint"),
    }

    // A failed worker stage must leave the owned journal unchanged. A successful
    // retry must publish exactly the layers the next cold boot will reopen.
    let compact = || {
        handler.handle_disk_compact(DiskCompact {
            target: DiskCompactionTarget::Disk {
                guest_path: "/data-disk".into(),
            },
            layers: None,
            dry_run: false,
        })
    };
    let before = fs::read(&journal).unwrap();
    reject_owned.store(true, Ordering::Release);
    assert!(matches!(compact().framed, Reply::Error(_)));
    assert_eq!(fs::read(&journal).unwrap(), before);

    assert!(matches!(compact().framed, Reply::DiskCompact(result) if result.output_layers == 2));
    let chain = load_runtime_owned_disk_chain(&runtime_dir, &owned_disk_id)
        .unwrap()
        .unwrap();
    assert_eq!(chain.layers.len(), 2);
    let disks = handler
        .disk_authority
        .as_ref()
        .unwrap()
        .disks
        .lock()
        .unwrap();
    assert!(
        chain
            .layers
            .iter()
            .zip(&disks[1].layers)
            .all(|(saved, live)| saved.path == live.path && saved.format == live.format.as_str())
    );
    drop(disks);

    // 3. Branch handoff captures both owned volumes in LocalBranchState.
    match handler
        .handle(
            ControlOperation::BranchCreate(BranchCreate {
                branch_id: "branch-owned-1".into(),
                child_name: "child-sbx".into(),
                memory_cache_dir: cache_dir,
                guest_flush: None,
                record_integrity: false,
            }),
            2,
        )
        .framed
    {
        Reply::Branch(res) => {
            let branch: LocalBranchState =
                serde_json::from_slice(&fs::read(res.path.join("branch.json")).unwrap()).unwrap();
            assert_eq!(branch.owned_volumes.len(), 2);
            assert_eq!(branch.disks.len(), 2);
        }
        Reply::Error(err) => panic!("expected Branch, got error: {err:?}"),
        _ => panic!("expected Branch"),
    }

    assert_ne!(fs::read(&journal).unwrap(), before);
}

#[test]
fn validate_safe_id_rejects_guest_invalid_attempt_ids() {
    assert!(UnkernelControlHandler::validate_safe_id("snap-1_ok", "checkpoint id").is_ok());
    assert!(UnkernelControlHandler::validate_safe_id(&"a".repeat(128), "checkpoint id").is_ok());

    for bad in [
        "",
        "bad id",
        "bad\tid",
        "snap.1",
        "a/b",
        "a\\b",
        "..",
        "non-ascii-é",
        &"x".repeat(129),
    ] {
        assert!(
            UnkernelControlHandler::validate_safe_id(bad, "checkpoint id").is_err(),
            "expected invalid id: {bad:?}"
        );
    }
}

#[test]
fn park_publishes_without_stopping_worker_and_duplicate_id_preserves_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let source_dir = dir.path().join("sandboxes/src");
    fs::create_dir_all(&source_dir).unwrap();
    let checkpoints_dir = source_dir.join("checkpoints");

    let sock_path = dir.path().join("worker.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let saw_stop = Arc::new(AtomicBool::new(false));
    let worker_saw_stop = Arc::clone(&saw_stop);
    let worker = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                let req: Value = serde_json::from_str(line.trim()).unwrap();
                line.clear();
                match req["op"].as_str() {
                    Some("flush_disks") => {
                        writeln!(writer, "{{\"ok\":true}}").unwrap();
                    }
                    Some("hold_snapshot") => {
                        if req["stop"].as_bool() == Some(true) {
                            worker_saw_stop.store(true, Ordering::Release);
                        }
                        let path = PathBuf::from(req["path"].as_str().unwrap());
                        fs::write(&path, b"parked-memory-image").unwrap();
                        writeln!(writer, "{{\"ok\":true,\"bytes\":19,\"held\":true}}").unwrap();
                        let mut decision = String::new();
                        let _ = reader.read_line(&mut decision);
                        writeln!(writer, "{{\"ok\":true,\"bytes\":19}}").unwrap();
                    }
                    _ => writeln!(writer, "{{\"ok\":true}}").unwrap(),
                }
            }
        }
    });

    let mut cfg = test_config(1, 1, 256, 256, "boot-park", checkpoints_dir.clone());
    cfg.worker_control_sock = Some(sock_path);
    let handler = UnkernelControlHandler::new(cfg);

    // 1. Park publishes `checkpoint.json` with `CaptureIntent::Park` and never asks the
    //    worker to stop mid-publication.
    let park_reply = handler
        .handle(
            ControlOperation::CheckpointCreate(CheckpointCreate {
                checkpoint_id: "same-id".into(),
                intent: CheckpointCaptureIntent::Park,
                guest_flush: None,
                record_integrity: false,
                retain_configuration: None,
                retain_configuration_block_capacity: None,
                retain_configuration_exec_limits: None,
                retain_configuration_freeze_resources: None,
                retain_configuration_storage: None,
            }),
            1,
        )
        .framed;
    match park_reply {
        Reply::Checkpoint(res) => {
            let state = res.checkpoint.expect("published checkpoint");
            assert_eq!(state.checkpoint_id, "same-id");
        }
        Reply::Error(err) => panic!("expected Checkpoint reply, got error: {err:?}"),
        _ => panic!("expected Checkpoint reply"),
    }
    assert!(
        !saw_stop.load(Ordering::Acquire),
        "Park must not stop the worker before checkpoint publication completes"
    );
    let manifest_path = checkpoints_dir.join("same-id/checkpoint.json");
    let original_manifest = fs::read(&manifest_path).unwrap();
    let parsed: CheckpointManifest = serde_json::from_slice(&original_manifest).unwrap();
    assert_eq!(parsed.capture_intent, CaptureIntent::Park);

    // 2. A duplicate checkpoint ID must fail upfront without altering the published manifest.
    let dup_reply = handler
        .handle(
            ControlOperation::CheckpointCreate(CheckpointCreate {
                checkpoint_id: "same-id".into(),
                intent: CheckpointCaptureIntent::FullSnapshot,
                guest_flush: None,
                record_integrity: false,
                retain_configuration: None,
                retain_configuration_block_capacity: None,
                retain_configuration_exec_limits: None,
                retain_configuration_freeze_resources: None,
                retain_configuration_storage: None,
            }),
            2,
        )
        .framed;
    match dup_reply {
        Reply::Error(err) => assert!(
            err.message.contains("already published"),
            "unexpected duplicate error: {}",
            err.message
        ),
        _ => panic!("expected duplicate Error reply"),
    }
    assert_eq!(
        fs::read(&manifest_path).unwrap(),
        original_manifest,
        "duplicate capture must not overwrite the published checkpoint manifest"
    );

    // 3. Invalid IDs (`snap.1`, empty, whitespace) and invalid retention flag combinations
    //    are rejected upfront before creating any checkpoint directory.
    for bad_id in ["snap.1", "", "   "] {
        let reply = handler
            .handle(
                ControlOperation::CheckpointCreate(CheckpointCreate {
                    checkpoint_id: bad_id.into(),
                    intent: CheckpointCaptureIntent::FullSnapshot,
                    guest_flush: None,
                    record_integrity: false,
                    retain_configuration: None,
                    retain_configuration_block_capacity: None,
                    retain_configuration_exec_limits: None,
                    retain_configuration_freeze_resources: None,
                    retain_configuration_storage: None,
                }),
                3,
            )
            .framed;
        assert!(
            matches!(reply, Reply::Error(_)),
            "expected error for {bad_id:?}"
        );
    }
    assert_eq!(
        fs::read_dir(&checkpoints_dir).unwrap().count(),
        1,
        "invalid IDs must not create replacement checkpoint directories"
    );

    assert!(
        UnkernelControlHandler::parse_retention_request(Some(false), None, Some(true), None, None)
            .is_err()
    );
    assert!(
        UnkernelControlHandler::parse_retention_request(Some(true), Some(true), None, None, None)
            .is_err()
    );
    let opted_out =
        UnkernelControlHandler::parse_retention_request(None, None, None, None, None).unwrap();
    assert!(!opted_out.retain_configuration);

    drop(handler);
    drop(worker);
}

#[test]
fn failed_thaw_preserves_published_checkpoint_and_populates_recovery_error() {
    let dir = tempfile::tempdir().unwrap();
    let source_dir = dir.path().join("sandboxes/src");
    fs::create_dir_all(&source_dir).unwrap();
    let checkpoints_dir = source_dir.join("checkpoints");

    let sock_path = dir.path().join("worker.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let worker = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                let req: Value = serde_json::from_str(line.trim()).unwrap();
                line.clear();
                match req["op"].as_str() {
                    Some("flush_disks") => {
                        writeln!(writer, "{{\"ok\":true}}").unwrap();
                    }
                    Some("hold_snapshot") => {
                        let path = PathBuf::from(req["path"].as_str().unwrap());
                        fs::write(&path, b"published-memory-image").unwrap();
                        writeln!(writer, "{{\"ok\":true,\"bytes\":22,\"held\":true}}").unwrap();
                        let mut decision = String::new();
                        let _ = reader.read_line(&mut decision);
                        writeln!(writer, "{{\"ok\":true,\"bytes\":22}}").unwrap();
                    }
                    _ => writeln!(writer, "{{\"ok\":true}}").unwrap(),
                }
            }
        }
    });

    let workload = WorkloadControl::new();
    workload.install_ready(
        14,
        GuestReady {
            applied_security_profile: None,
            restore_tcp_reset_version: None,
            freeze_resources_version: None,
            p9_resume_version: Some(1),
            private_exec_defaults: false,
            public: Ready::default(),
            init_observation: None,
        },
        false,
    );
    let rt = Runtime::new().unwrap();
    let mut rx = workload.start();
    let parker = Arc::clone(&workload);
    let park_task = rt.spawn(async move {
        loop {
            if parker.gated() {
                parker.park(false);
            }
            parker.changed.notified().await;
        }
    });
    let workload_responder = Arc::clone(&workload);
    let responder = std::thread::spawn(move || {
        while let Some(frame) = rx.blocking_recv() {
            let msg = codec::decode_message_frame(&frame.0).unwrap();
            match msg.t {
                MessageType::WorkloadFreeze => {
                    let attempt = msg.payload::<WorkloadFreeze>().unwrap().attempt_id;
                    workload_responder
                        .reply(
                            Message::with_payload(
                                MessageType::WorkloadFrozen,
                                msg.id,
                                &GuestFrozen {
                                    frozen: WorkloadFrozen {
                                        attempt_id: attempt,
                                        guest_bulk_bytes_target: 0,
                                        input_credit: WorkloadTransportCredit::default(),
                                        external_mounts_synced: true,
                                    },
                                    frozen_resources: None,
                                    active_host_shares: Some(ActiveHostShareRefs::default()),
                                },
                            )
                            .unwrap(),
                        )
                        .unwrap();
                }
                MessageType::WorkloadThaw => {
                    let attempt = msg.payload::<WorkloadThaw>().unwrap().attempt_id;
                    workload_responder
                        .reply(
                            Message::with_payload(
                                MessageType::CoreError,
                                msg.id,
                                &CoreError {
                                    kind: CoreErrorKind::CapabilityUnavailable,
                                    message: "simulated post-publication thaw failure".into(),
                                    offending_type: Some(MessageType::WorkloadThaw.as_str().into()),
                                    init_failure: None,
                                    workload_failure: Some(WorkloadFailure {
                                        attempt_id: attempt,
                                        disposition: WorkloadFailureDisposition::RecoveryRequired,
                                    }),
                                },
                            )
                            .unwrap(),
                        )
                        .unwrap();
                    break;
                }
                _ => {}
            }
        }
    });

    let disk_auth = UnkernelDiskAuthority {
        sandboxes_dir: dir.path().join("sandboxes"),
        source_name: "src".into(),
        runtime_dir: dir.path().join("runtime"),
        agent_sock: None,
        launch_base: None,
        tokio_handle: rt.handle().clone(),
        root_guest_name: None,
        disks: Mutex::new(Vec::new()),
        generation: AtomicU64::new(0),
        owned_volumes: Vec::new(),
        owned_mounts: Vec::new(),
        external_disks: Mutex::new(Vec::new()),
        unmanaged_disks: Vec::new(),
        unavailable_disks: Vec::new(),
    };

    let mut cfg = test_config(1, 1, 256, 256, "boot-thaw-fail", checkpoints_dir.clone());
    cfg.worker_control_sock = Some(sock_path);
    cfg.disk_authority = Some(disk_auth);
    cfg.workload_control = Some(Arc::clone(&workload));
    let handler = UnkernelControlHandler::new(cfg);

    let response = handler.handle(
        ControlOperation::CheckpointCreate(CheckpointCreate {
            checkpoint_id: "snap-thaw-fail".into(),
            intent: CheckpointCaptureIntent::FullSnapshot,
            guest_flush: None,
            record_integrity: false,
            retain_configuration: None,
            retain_configuration_block_capacity: None,
            retain_configuration_exec_limits: None,
            retain_configuration_freeze_resources: None,
            retain_configuration_storage: None,
        }),
        1,
    );

    match response.framed {
        Reply::Checkpoint(res) => {
            let state = res
                .checkpoint
                .expect("published checkpoint must be preserved when thaw fails");
            assert_eq!(state.checkpoint_id, "snap-thaw-fail");
            let err = res
                .recovery_error
                .expect("recovery_error must be populated when thaw fails");
            assert!(err.contains("thaw"), "unexpected recovery_error: {err}");
        }
        Reply::Error(err) => {
            panic!("expected Reply::Checkpoint with recovery_error, got Reply::Error({err:?})")
        }
        _ => panic!("expected Reply::Checkpoint with recovery_error"),
    }
    assert!(!response.json.ok);
    assert!(
        response
            .json
            .error
            .as_deref()
            .is_some_and(|e| e.contains("thaw"))
    );
    assert!(
        checkpoints_dir
            .join("snap-thaw-fail/checkpoint.json")
            .is_file(),
        "published checkpoint.json must remain on disk"
    );

    park_task.abort();
    drop(handler);
    drop(workload);
    let _ = responder.join();
    drop(worker);
}

#[test]
fn apply_pair_leaves_cpus_and_memory_unchanged_when_either_side_fails() {
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("worker.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let ops = Arc::new(Mutex::new(Vec::<(String, u64)>::new()));
    let worker_ops = Arc::clone(&ops);
    let worker = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                let req: Value = serde_json::from_str(line.trim()).unwrap();
                line.clear();
                match req["op"].as_str() {
                    Some("set_memory") => {
                        let mib = req["memory_mib"].as_u64().unwrap();
                        worker_ops.lock().unwrap().push(("set_memory".into(), mib));
                        if mib == 64 {
                            writeln!(
                                writer,
                                "{{\"ok\":false,\"error\":\"memory resize failed with errno -12 (current memory: 512 MiB)\",\"memory_mib\":512}}"
                            )
                            .unwrap();
                        } else {
                            writeln!(writer, "{{\"ok\":true,\"memory_mib\":{mib}}}").unwrap();
                        }
                    }
                    Some("set_cpus") => {
                        let cpus = req["cpus"].as_u64().unwrap();
                        worker_ops.lock().unwrap().push(("set_cpus".into(), cpus));
                        if cpus == 4 {
                            writeln!(
                                writer,
                                "{{\"ok\":false,\"error\":\"cpu hotplug failed with errno -16 (online CPUs: 2)\",\"cpus\":2}}"
                            )
                            .unwrap();
                        } else {
                            writeln!(writer, "{{\"ok\":true,\"cpus\":{cpus}}}").unwrap();
                        }
                    }
                    _ => writeln!(writer, "{{\"ok\":true}}").unwrap(),
                }
            }
        }
    });

    let shared_limit = Arc::new(AtomicU64::new(512 << 20));
    let mut cfg = test_config(2, 4, 512, 768, "boot-pair", dir.path().join("checkpoints"));
    cfg.shared_memory_limit_bytes = Arc::clone(&shared_limit);
    cfg.worker_control_sock = Some(sock_path);
    let handler = UnkernelControlHandler::new(cfg);

    // 1. Memory shrink fails -> CPUs are never touched.
    let err = handler
        .handle_resize(ResizeRequest::ApplyPair {
            runtime_boot_id: "boot-pair".into(),
            online: 3,
            total_mib: 64,
        })
        .unwrap_err();
    assert!(err.message.contains("-12"));
    assert_eq!(handler.cpu_state().requested_online, 2);
    assert_eq!(handler.memory_state().target_mib, 512);
    assert_eq!(shared_limit.load(Ordering::Acquire), 512 << 20);
    assert_eq!(*ops.lock().unwrap(), vec![("set_memory".into(), 64)]);

    // 2. Memory grow + CPU failure -> CPUs run first so memory is never touched.
    ops.lock().unwrap().clear();
    let err = handler
        .handle_resize(ResizeRequest::ApplyPair {
            runtime_boot_id: "boot-pair".into(),
            online: 4,
            total_mib: 640,
        })
        .unwrap_err();
    assert!(err.message.contains("-16"));
    assert_eq!(handler.cpu_state().requested_online, 2);
    assert_eq!(handler.memory_state().target_mib, 512);
    assert_eq!(shared_limit.load(Ordering::Acquire), 512 << 20);
    assert_eq!(*ops.lock().unwrap(), vec![("set_cpus".into(), 4)]);

    // 3. Memory shrink succeeds + CPU fails -> memory deflates back up to 512 MiB.
    ops.lock().unwrap().clear();
    let err = handler
        .handle_resize(ResizeRequest::ApplyPair {
            runtime_boot_id: "boot-pair".into(),
            online: 4,
            total_mib: 256,
        })
        .unwrap_err();
    assert!(err.message.contains("-16"));
    assert_eq!(handler.cpu_state().requested_online, 2);
    assert_eq!(handler.memory_state().target_mib, 512);
    assert_eq!(handler.memory_state().current_mib, 512);
    assert_eq!(shared_limit.load(Ordering::Acquire), 512 << 20);
    assert_eq!(
        *ops.lock().unwrap(),
        vec![
            ("set_memory".into(), 256),
            ("set_cpus".into(), 4),
            ("set_memory".into(), 512),
        ]
    );

    // 4. Restored/forked initial live capacity separates requested target from actual memory.
    let restored_limit = Arc::new(AtomicU64::new(0));
    let mut restored_cfg = test_config(
        2,
        4,
        512,
        768,
        "boot-restored",
        dir.path().join("cp-restored"),
    );
    restored_cfg.target_vcpus = 2;
    restored_cfg.actual_vcpus = 2;
    restored_cfg.target_memory_mib = 128;
    restored_cfg.actual_memory_mib = 141;
    restored_cfg.shared_memory_limit_bytes = Arc::clone(&restored_limit);
    let restored_handler = UnkernelControlHandler::new(restored_cfg);
    assert_eq!(restored_handler.memory_state().target_mib, 128);
    assert_eq!(restored_handler.memory_state().current_mib, 141);
    assert_eq!(restored_limit.load(Ordering::Acquire), 141 << 20);

    // 5. A rejected resize that reports a different actual capacity (e.g. boot balloon
    //    shortfall) updates actual/metrics state while preserving requested `target_mib`.
    let dir2 = tempfile::tempdir().unwrap();
    let sock2 = dir2.path().join("worker2.sock");
    let listener2 = UnixListener::bind(&sock2).unwrap();
    let worker2 = std::thread::spawn(move || {
        for stream in listener2.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                line.clear();
                writeln!(
                    writer,
                    "{{\"ok\":false,\"error\":\"boot floor shortfall\",\"memory_mib\":85}}"
                )
                .unwrap();
            }
        }
    });
    let limit2 = Arc::new(AtomicU64::new(64 << 20));
    let mut cfg2 = test_config(
        2,
        4,
        64,
        768,
        "boot-partial",
        dir2.path().join("checkpoints"),
    );
    cfg2.shared_memory_limit_bytes = Arc::clone(&limit2);
    cfg2.worker_control_sock = Some(sock2);
    let handler2 = UnkernelControlHandler::new(cfg2);
    let err = handler2.apply_memory_target(65).unwrap_err();
    assert!(err.contains("boot floor shortfall"));
    assert_eq!(handler2.memory_state().target_mib, 64);
    assert_eq!(handler2.memory_state().current_mib, 85);
    assert_eq!(limit2.load(Ordering::Acquire), 85 << 20);

    drop(handler2);
    drop(worker2);
    drop(handler);
    drop(worker);
}

#[test]
fn full_checkpoint_captures_managed_external_disk_and_refuses_unmanaged_or_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let sandboxes_dir = dir.path().join("sandboxes");
    let source_dir = sandboxes_dir.join("src-ext");
    let runtime_dir = source_dir.join("runtime");
    let checkpoints_dir = source_dir.join("checkpoints");
    fs::create_dir_all(&runtime_dir).unwrap();
    fs::create_dir_all(&checkpoints_dir).unwrap();

    let root_disk = source_dir.join("upper.ext4");
    let ext_disk = source_dir.join("named_vol.ext4");
    fs::write(&root_disk, vec![0xAAu8; 8192]).unwrap();
    fs::write(&ext_disk, vec![0xBBu8; 16384]).unwrap();

    let metadata = fs::metadata(&ext_disk).unwrap();
    let identity = [metadata.dev().to_string(), metadata.ino().to_string()];
    let mismatch = Arc::new(AtomicBool::new(true));
    let worker_mismatch = mismatch.clone();
    let worker_sock = dir.path().join("worker.sock");
    let listener = UnixListener::bind(&worker_sock).unwrap();
    let worker = std::thread::spawn(move || {
        let mut decisions = Vec::new();
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let req: Value = serde_json::from_str(&line).unwrap();
            match req["op"].as_str().unwrap_or("") {
                "flush_disks" => {
                    let _ = writeln!(
                        writer,
                        r#"{{"ok":true,"sizes":{{"wdb":8192,"wdc":16384}},"cpus":1,"memory_mib":256}}"#
                    );
                }
                "hold_snapshot" => {
                    let dest = PathBuf::from(req["path"].as_str().unwrap());
                    fs::write(&dest, b"wasm-memory").unwrap();
                    let opened = if worker_mismatch.load(Ordering::Acquire) {
                        ["wrong".into(), "inode".into()]
                    } else {
                        identity.clone()
                    };
                    let reply = json!({
                        "ok": true, "bytes": 11, "held": true,
                        "disk_sizes": {"wdb": 8192, "wdc": 16384},
                        "disk_identities": {"wdc": opened},
                    });
                    let _ = writeln!(writer, "{reply}");
                    decisions.push(std::thread::spawn(move || {
                        let mut action = String::new();
                        let _ = reader.read_line(&mut action);
                        let _ = writeln!(writer, r#"{{"ok":true}}"#);
                    }));
                }
                "stage_disk" => {
                    let _ = writeln!(writer, r#"{{"ok":true,"held":true,"size":8192}}"#);
                    decisions.push(std::thread::spawn(move || {
                        let mut action = String::new();
                        let _ = reader.read_line(&mut action);
                        let _ = writeln!(writer, r#"{{"ok":true}}"#);
                    }));
                }
                other => {
                    let _ = writeln!(writer, r#"{{"ok":false,"error":"unexpected {other}"}}"#);
                }
            }
        }
        for decision in decisions {
            decision.join().unwrap();
        }
    });

    let rt = Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let workload = WorkloadControl::new();
    workload.install_ready(
        14,
        GuestReady {
            p9_resume_version: Some(1),
            ..Default::default()
        },
        false,
    );
    let guest = Arc::clone(&workload);
    let mut writes = guest.start();
    let seen_selectors = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let seen_clone = Arc::clone(&seen_selectors);
    rt.spawn(async move {
        loop {
            let changed = guest.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            guest.park(false);
            tokio::select! {
                _ = changed => continue,
                write = writes.recv() => {
                    let Some(write) = write else { break };
                    let req = codec::decode_message_frame(&write.0).unwrap();
                    let reply = match req.t {
                        MessageType::WorkloadFreeze => {
                            let freeze = req.payload::<WorkloadFreeze>().unwrap();
                            seen_clone.lock().unwrap().push(freeze.external_mount_tags.clone());
                            Message::with_payload(
                                MessageType::WorkloadFrozen,
                                req.id,
                                &GuestFrozen {
                                    frozen: WorkloadFrozen {
                                        external_mounts_synced: true,
                                        attempt_id: freeze.attempt_id,
                                        guest_bulk_bytes_target: 0,
                                        input_credit: Default::default(),
                                    },
                                    frozen_resources: None,
                                    active_host_shares: Some(ActiveHostShareRefs::default()),
                                },
                            )
                        }
                        MessageType::WorkloadThaw => Message::with_payload(
                            MessageType::WorkloadThawed,
                            req.id,
                            &WorkloadThawed {
                                attempt_id: req.payload::<WorkloadThaw>().unwrap().attempt_id,
                            },
                        ),
                        _ => panic!("unexpected message"),
                    };
                    guest.reply(reply.unwrap()).unwrap();
                }
            }
        }
    });

    let ext_spec = DiskMountSpec {
        id: "named_vol".into(),
        host: ext_disk.clone(),
        layers: Vec::new(),
        guest: "/mnt/data".into(),
        format: DiskImageFormat::Raw,
        fstype: Some("ext4".into()),
        readonly: false,
        snapshot_owned: true,
        lifecycle_owned: false,
    };
    let ext_bootstrap = GuestBootstrap {
        disk_mounts: vec![BootstrapDiskMount {
            id: "named_vol".into(),
            guest_path: "/mnt/data".into(),
            fstype: Some("ext4".into()),
            flags: BootstrapMountFlags::default(),
        }],
        ..GuestBootstrap::default()
    };
    let opened = RuntimeOwnedAdditionalDisk::open_independent(
        std::slice::from_ref(&ext_spec),
        &ext_bootstrap,
    )
    .unwrap();
    assert_eq!(opened.len(), 1);
    let (_, provider) = opened.into_iter().next().unwrap();

    let disk_auth = UnkernelDiskAuthority {
        sandboxes_dir: sandboxes_dir.clone(),
        source_name: "src-ext".into(),
        runtime_dir: runtime_dir.clone(),
        agent_sock: None,
        launch_base: Some(root_disk.clone()),
        tokio_handle: rt.handle().clone(),
        root_guest_name: Some("wdb".into()),
        disks: Mutex::new(vec![
            UnkernelDiskSpec {
                guest_name: "wdb".into(),
                path: root_disk.clone(),
                format: UnkernelDiskFormat::Raw,
                readonly: false,
                layers: vec![UnkernelDiskLayerSpec {
                    path: root_disk.clone(),
                    format: UnkernelDiskFormat::Raw,
                }],
                unavailable: false,
                size_bytes: None,
                rebindable: true,
            },
            UnkernelDiskSpec {
                guest_name: "wdc".into(),
                path: ext_disk.clone(),
                format: UnkernelDiskFormat::Raw,
                readonly: false,
                layers: vec![UnkernelDiskLayerSpec {
                    path: ext_disk,
                    format: UnkernelDiskFormat::Raw,
                }],
                unavailable: false,
                size_bytes: None,
                rebindable: false,
            },
        ]),
        owned_mounts: Vec::new(),
        owned_volumes: Vec::new(),
        external_disks: Mutex::new(vec![UnkernelExternalDisk {
            guest_name: "wdc".into(),
            guest_path: "/mnt/data".into(),
            mount_flags: BootstrapMountFlags::default(),
            provider,
        }]),
        unmanaged_disks: Vec::new(),
        unavailable_disks: Vec::new(),
        generation: AtomicU64::new(0),
    };

    let mut cfg = test_config(1, 2, 256, 512, "boot-ext-1", checkpoints_dir.clone());
    cfg.worker_control_sock = Some(worker_sock.clone());
    cfg.worker_pid = Arc::new(AtomicU32::new(std::process::id()));
    cfg.disk_authority = Some(disk_auth);
    cfg.workload_control = Some(Arc::clone(&workload));
    let handler = UnkernelControlHandler::new(cfg);

    let capture = |id: &str| {
        handler
            .handle(
                ControlOperation::CheckpointCreate(CheckpointCreate {
                    intent: CheckpointCaptureIntent::FullSnapshot,
                    retain_configuration: None,
                    retain_configuration_block_capacity: None,
                    retain_configuration_exec_limits: None,
                    retain_configuration_freeze_resources: None,
                    retain_configuration_storage: None,
                    guest_flush: Some(GuestFlush::Required),
                    record_integrity: true,
                    checkpoint_id: id.into(),
                }),
                1,
            )
            .framed
    };

    // Equal capacities cannot authorize copying a different file from the worker's.
    assert!(
        matches!(capture("wrong-inode"), Reply::Error(err) if err.message.contains("identity"))
    );
    assert!(!checkpoints_dir.join("wrong-inode").exists());
    mismatch.store(false, Ordering::Release);

    // Full capture preserves integrity, topology and required writeback.
    match capture("ext-full-cp") {
        Reply::Checkpoint(res) => {
            let cp = res.checkpoint.expect("checkpoint state");
            let manifest: CheckpointManifest =
                serde_json::from_slice(&fs::read(cp.path.join("checkpoint.json")).unwrap())
                    .unwrap();
            let store = LocalObjectStore::open(&cp.path).unwrap();
            let disk_manifests: Vec<DiskGenerationManifest> = manifest
                .disks
                .iter()
                .map(|id| {
                    serde_json::from_slice(&fs::read(store.object_path(id)).unwrap()).unwrap()
                })
                .collect();
            let ext_entry = disk_manifests
                .iter()
                .find(|d| d.device_id == "named_vol")
                .expect("external disk manifest entry");
            assert_eq!(ext_entry.layers[0].virtual_size, 16384);
            assert!(
                ext_entry
                    .layers
                    .iter()
                    .all(|layer| layer.integrity_root.is_some())
            );
            assert!(manifest.resources.iter().any(|r| {
                r.id == "block:named_vol"
                    && r.binding.get("managed_disk").map(String::as_str) == Some("true")
                    && r.binding.get("guest_path").map(String::as_str) == Some("/mnt/data")
                    && !r.binding.contains_key("lifecycle_owned")
            }));
            let exec: UnkernelCheckpointManifest = serde_json::from_slice(
                &fs::read(store.object_path(&manifest.execution_state)).unwrap(),
            )
            .unwrap();
            assert_eq!(exec.version, 1);
            assert_eq!(exec.disks.len(), 1);
            assert_eq!(exec.disks[0].device_id, "named_vol");
            assert_eq!(exec.disks[0].guest_name, "wdc");
            assert_eq!(exec.disks[0].capacity_bytes, 16384);
            assert!(!exec.disks[0].lifecycle_owned);
        }
        Reply::Error(err) => panic!("expected full checkpoint reply, got error: {err:?}"),
        _ => panic!("expected full checkpoint reply"),
    }
    assert!(
        seen_selectors
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains(&"path:/mnt/data".to_string())
    );

    // 2. Disk-only checkpoint excludes the independent external disk and does not flush it.
    match handler
        .handle(
            ControlOperation::DiskCheckpointCreate(DiskCheckpointCreate {
                retain_configuration: None,
                retain_configuration_block_capacity: None,
                retain_configuration_exec_limits: None,
                retain_configuration_freeze_resources: None,
                retain_configuration_storage: None,
                guest_flush: Some(GuestFlush::Required),
                checkpoint_id: "ext-disk-cp".into(),
            }),
            2,
        )
        .framed
    {
        Reply::DiskCheckpoint(state) => {
            let dm: DiskGenerationManifest =
                serde_json::from_slice(&fs::read(state.path.join("disk-generation.json")).unwrap())
                    .unwrap();
            assert_ne!(dm.device_id, "named_vol");
        }
        Reply::Error(err) => panic!("expected disk-only checkpoint reply, got error: {err:?}"),
        _ => panic!("expected disk-only checkpoint reply"),
    }
    assert!(
        !seen_selectors
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains(&"path:/mnt/data".to_string()),
        "disk-only required flush must not include independent external disks"
    );

    // 3. Unmanaged external disks and unavailable restored disks refuse full capture before freeze.
    for (unmanaged, unavailable, expected) in [
        (
            vec!["raw_img".into()],
            Vec::new(),
            "do not have immutable snapshot providers",
        ),
        (Vec::new(), vec!["/mnt/missing".into()], "lack host backing"),
    ] {
        let blocked_auth = UnkernelDiskAuthority {
            sandboxes_dir: sandboxes_dir.clone(),
            source_name: "src-ext".into(),
            runtime_dir: runtime_dir.clone(),
            agent_sock: None,
            launch_base: Some(root_disk.clone()),
            tokio_handle: rt.handle().clone(),
            root_guest_name: Some("wdb".into()),
            disks: Mutex::new(vec![UnkernelDiskSpec {
                guest_name: "wdb".into(),
                path: root_disk.clone(),
                format: UnkernelDiskFormat::Raw,
                readonly: false,
                layers: vec![UnkernelDiskLayerSpec {
                    path: root_disk.clone(),
                    format: UnkernelDiskFormat::Raw,
                }],
                unavailable: false,
                size_bytes: None,
                rebindable: true,
            }]),
            owned_mounts: Vec::new(),
            owned_volumes: Vec::new(),
            external_disks: Mutex::new(Vec::new()),
            unmanaged_disks: unmanaged,
            unavailable_disks: unavailable,
            generation: AtomicU64::new(0),
        };
        let mut blocked_cfg = test_config(1, 2, 256, 512, "boot-blocked", checkpoints_dir.clone());
        blocked_cfg.worker_control_sock = Some(worker_sock.clone());
        blocked_cfg.worker_pid = Arc::new(AtomicU32::new(std::process::id()));
        blocked_cfg.disk_authority = Some(blocked_auth);
        blocked_cfg.workload_control = Some(Arc::clone(&workload));
        let blocked = UnkernelControlHandler::new(blocked_cfg);
        if expected == "lack host backing" {
            assert!(
                blocked
                    .freeze_guest("required-pause", true, false)
                    .is_err_and(|err| err.contains("unavailable external disk"))
            );
        }
        let freezes_before = seen_selectors.lock().unwrap().len();
        match blocked
            .handle(
                ControlOperation::CheckpointCreate(CheckpointCreate {
                    intent: CheckpointCaptureIntent::FullSnapshot,
                    retain_configuration: None,
                    retain_configuration_block_capacity: None,
                    retain_configuration_exec_limits: None,
                    retain_configuration_freeze_resources: None,
                    retain_configuration_storage: None,
                    guest_flush: None,
                    record_integrity: false,
                    checkpoint_id: "blocked-cp".into(),
                }),
                3,
            )
            .framed
        {
            Reply::Error(err) => assert!(
                err.message.contains(expected),
                "expected `{expected}`, got `{}`",
                err.message
            ),
            _ => panic!("expected refusal"),
        }
        assert_eq!(
            seen_selectors.lock().unwrap().len(),
            freezes_before,
            "ineligible disk must fail before freezing guest"
        );
    }

    drop(handler);
    drop(UnixStream::connect(&worker_sock).unwrap());
    worker.join().unwrap();
}
