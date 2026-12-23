//! Retained resize reads must never perform guest I/O on the ordinary control queue.

use std::sync::{Arc, atomic::AtomicBool};
use std::time::Duration;

use microsandbox_protocol::resize::{ResizeObservation, ResizeOutcome};
use tokio::{net::UnixListener, time::timeout};

use super::*;
use crate::runner::workload_control::WorkloadControl;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn executor(root: &Path, socket: &Path) -> Arc<RuntimeControlExecutor> {
    // Construction only: no firmware, hypervisor or guest process is entered by this fixture.
    let vm = msb_krun::VmBuilder::new().build().unwrap();
    let config = VmConfig {
        libkrunfw_path: Default::default(),
        thp: Default::default(),
        nested_virt: Default::default(),
        guest_clock: Default::default(),
        memory_cache_dir: None,
        vcpus: 1,
        memory_mib: 256,
        max_cpus: 1,
        max_memory_mib: 256,
        cpu_placement: Default::default(),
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
        rootfs_vmdk: None,
        rootfs_upper: None,
        rootfs_upper_spec: None,
        mounts: Vec::new(),
        file_mounts: Vec::new(),
        owned_volumes: Vec::new(),
        disks: Vec::new(),
        vsock: Vec::new(),
        #[cfg(unix)]
        backends: Vec::new(),
        init_path: None,
        bootstrap: Default::default(),
        exec_path: None,
        exec_args: Vec::new(),
        #[cfg(feature = "net")]
        network: Default::default(),
        #[cfg(feature = "net")]
        deployment_profile: Default::default(),
        #[cfg(feature = "net")]
        multi_tenant: Default::default(),
        #[cfg(feature = "net")]
        sandbox_slot: 1,
        checkpoint_restore: None,
    };

    let db = microsandbox_db::DbWriteConnection::open(
        &root.join("catalog.db"),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let owner = crate::retention::RetentionOwner {
        catalog_file: [0, 0],
        sandbox_id: 1,
        sandbox_created_at: None,
        run_id: 1,
        run_started_at: "fixture".into(),
        runtime_boot_id: new_runtime_boot_id(),
    };
    let boot = owner.runtime_boot_id.clone();
    let retention = crate::retention::RetentionJournal::begin_start(root, owner).unwrap();
    Arc::new(
        RuntimeControlExecutor::new(
            vm.control_handle(),
            #[cfg(feature = "net")]
            None,
            &root.join("run"),
            None,
            None,
            &config,
            false,
            &GuestBootstrap::default(),
            tokio::runtime::Handle::current(),
            crate::runner::agent_connection::AgentConnector::path(socket),
            Arc::new(crate::runner::relay::RelayIdleState::default()),
            WorkloadControl::new(),
            Arc::new(AtomicBool::new(false)),
            None,
            Default::default(),
            ConfirmedMemoryLimit::boot(256 << 20, vm.metrics_handle()),
            None,
            Default::default(),
            Some((retention, db)),
            boot,
            #[cfg(target_os = "linux")]
            None,
        )
        .unwrap(),
    )
}

fn pending(executor: &RuntimeControlExecutor) -> ResizeRequest {
    let mut state = executor.state.lock().unwrap();
    let target = ResizeTarget::Cpus { online: 2 };
    state.resize.accepted(
        "pending".into(),
        target.clone(),
        target,
        ResourceResizeStatus {
            resource: ResourceKind::Cpus,
            requested: "2".into(),
            actual: "1".into(),
            enforced: "1".into(),
            state: ResourceConvergenceState::Accepted,
        },
    );
    ResizeRequest::Read {
        runtime_boot_id: state.runtime_boot_id.clone(),
        id: "pending".into(),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn pending_reads_return_without_connecting_to_the_guest() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let executor = executor(root.path(), &socket).await;
    let request = pending(&executor);
    let read = Arc::clone(&executor);
    let response = timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(move || read.resize_request(request)),
    )
    .await
    .expect("a retained read waited for guest I/O")
    .unwrap()
    .unwrap();
    assert_eq!(response.operations.len(), 1);
    assert_eq!(response.operations[0].outcome, ResizeOutcome::Pending);
    assert_eq!(
        response.operations[0].observation,
        ResizeObservation::Unavailable
    );
    assert_eq!(response.operations[0].status.actual, "1");
    assert!(
        timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
    // Many reads coalesce to a wake permit; they do not launch per-reader queries.
    timeout(
        Duration::from_millis(100),
        executor.resize_observer.wake.notified(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn pending_reads_and_host_observation_continue_while_background_guest_io_stalls() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let executor = executor(root.path(), &socket).await;
    let request = pending(&executor);
    executor.start_resize_observer();
    // The real observer connects to a peer that deliberately never answers its handshake.
    let (stalled, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let reads = Arc::clone(&executor);
    let responses = timeout(
        Duration::from_millis(500),
        tokio::task::spawn_blocking(move || {
            let mut responses = Vec::new();
            for _ in 0..16 {
                responses.push(reads.resize_request(request.clone()).unwrap());
                responses.push(
                    reads
                        .resize_request(ResizeRequest::Current {
                            runtime_boot_id: reads.state().runtime_boot_id,
                        })
                        .unwrap(),
                );
                assert!(reads.execute_legacy(ControlRequest::PauseState).ok);
            }
            responses
        }),
    )
    .await
    .expect("guest observation blocked host control")
    .unwrap();
    assert!(
        responses
            .iter()
            .all(|response| response.operations[0].outcome == ResizeOutcome::Pending)
    );
    assert!(
        timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
    drop(stalled);
}

#[tokio::test]
async fn retained_reads_report_paused_without_fabricating_completion() {
    let root = tempfile::tempdir().unwrap();
    let executor = executor(root.path(), &root.path().join("missing.sock")).await;
    let request = pending(&executor);
    executor.state.lock().unwrap().lifecycle = RuntimeLifecycle::Quiescing;
    let read = Arc::clone(&executor);
    let response = tokio::task::spawn_blocking(move || read.resize_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.operations[0].outcome, ResizeOutcome::Pending);
    assert_eq!(
        response.operations[0].observation,
        ResizeObservation::Paused
    );
    assert_eq!(response.operations[0].status.actual, "1");
}

#[tokio::test]
async fn fenced_labels_and_resize_requests_honor_boot_revision_and_dedup() {
    use microsandbox_protocol::control::{ControlOperation, FencedRequest};
    use microsandbox_protocol::labels::{LABELS_REQUEST, LabelsRequest, LabelsResponse};
    use microsandbox_protocol::resize::RESIZE_REQUEST;
    use microsandbox_protocol::wire::Envelope;

    use crate::runner::control::handler::{ControlContext, Handler, Reply};

    let root = tempfile::tempdir().unwrap();
    let executor = executor(root.path(), &root.path().join("missing.sock")).await;
    let state = executor.state();
    let context = ControlContext {
        supervisor_owns_labels: false,
        executor: Arc::clone(&executor),
    };

    let labels_cmd = Envelope::new(2, LABELS_REQUEST, &LabelsRequest::Hello)
        .unwrap()
        .encode()
        .unwrap();
    let fenced_labels = FencedRequest {
        request_id: "req-labels-1".into(),
        runtime_boot_id: state.runtime_boot_id.clone(),
        expected_revision: Some(state.revision),
        operation_id: Some("op-1".into()),
        command: labels_cmd.clone(),
    };
    let response = context.handle(ControlOperation::Fenced(fenced_labels.clone()), 3);
    let Reply::Fenced(fenced_result) = response.framed else {
        panic!("expected fenced labels reply");
    };
    let inner = Envelope::decode(&fenced_result.response).unwrap();
    let decoded: LabelsResponse = inner.payload().unwrap();
    assert!(matches!(
        decoded,
        LabelsResponse::Supported {
            runtime_boot_id,
            config_delta: true,
            caller_overrides_delta: true,
            exec_defaults: true,
            ..
        } if runtime_boot_id == state.runtime_boot_id
    ));

    // Exact replay with the same request_id and bytes returns the cached fenced result.
    let replay = context.handle(ControlOperation::Fenced(fenced_labels), 3);
    let Reply::Fenced(replayed_result) = replay.framed else {
        panic!("expected replayed fenced reply");
    };
    assert_eq!(replayed_result, fenced_result);

    // Reusing the same request_id with different command bytes must be rejected.
    let resize_cmd = Envelope::new(2, RESIZE_REQUEST, &ResizeRequest::Hello)
        .unwrap()
        .encode()
        .unwrap();
    let conflict = context.handle(
        ControlOperation::Fenced(FencedRequest {
            request_id: "req-labels-1".into(),
            runtime_boot_id: state.runtime_boot_id.clone(),
            expected_revision: Some(state.revision),
            operation_id: Some("op-1".into()),
            command: resize_cmd.clone(),
        }),
        3,
    );
    assert!(matches!(
        conflict.framed,
        Reply::Error(err) if err.code == "request_id_conflict"
    ));

    // Fresh request_id executes fenced resize Hello cleanly.
    let resize_reply = context.handle(
        ControlOperation::Fenced(FencedRequest {
            request_id: "req-resize-1".into(),
            runtime_boot_id: state.runtime_boot_id.clone(),
            expected_revision: Some(state.revision),
            operation_id: Some("op-2".into()),
            command: resize_cmd.clone(),
        }),
        3,
    );
    let Reply::Fenced(resize_result) = resize_reply.framed else {
        panic!("expected fenced resize reply");
    };
    let inner_resize: microsandbox_protocol::resize::ResizeResponse =
        Envelope::decode(&resize_result.response)
            .unwrap()
            .payload()
            .unwrap();
    assert!(inner_resize.operations.is_empty());

    // Wrong boot id or wrong revision must be rejected before execution.
    let wrong_boot = context.handle(
        ControlOperation::Fenced(FencedRequest {
            request_id: "req-wrong-boot".into(),
            runtime_boot_id: "boot-other".into(),
            expected_revision: Some(state.revision),
            operation_id: None,
            command: labels_cmd,
        }),
        3,
    );
    assert!(matches!(
        wrong_boot.framed,
        Reply::Error(err) if err.code == "stale_runtime_boot"
    ));
    let wrong_rev = context.handle(
        ControlOperation::Fenced(FencedRequest {
            request_id: "req-wrong-rev".into(),
            runtime_boot_id: state.runtime_boot_id,
            expected_revision: Some(state.revision + 99),
            operation_id: None,
            command: resize_cmd,
        }),
        3,
    );
    assert!(matches!(
        wrong_rev.framed,
        Reply::Error(err) if err.code == "revision_conflict"
    ));
}
