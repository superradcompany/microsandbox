//! Kernel identity and actual shared-connection tests; no VM is needed here.

use std::time::Duration;

use microsandbox_db::pool::DbPools;
use sea_orm::ConnectionTrait;

use super::identity::DatabaseIdentity;

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn database_identity_detects_replacement_but_not_ordinary_writes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("database");
    let pools = DbPools::open(&path, 1, Duration::from_secs(5), Duration::from_secs(5))
        .await
        .unwrap();
    pools
        .write()
        .execute_unprepared("CREATE TABLE item (id INTEGER)")
        .await
        .unwrap();
    let identity = DatabaseIdentity::capture(&path).await.unwrap();
    pools
        .write()
        .execute_unprepared("INSERT INTO item VALUES (1)")
        .await
        .unwrap();
    identity.verify().unwrap();
    pools.read().inner().close_by_ref().await.unwrap();
    pools.write().inner().close_by_ref().await.unwrap();
    std::fs::rename(&path, directory.path().join("old")).unwrap();
    assert!(matches!(
        identity.verify(),
        Err(microsandbox_control_client::ControlClientError::RuntimeChanged)
    ));
    std::fs::write(&path, b"replacement").unwrap();
    assert!(matches!(
        identity.verify(),
        Err(microsandbox_control_client::ControlClientError::RuntimeChanged)
    ));
}

#[cfg(unix)]
mod unix {
    use futures::FutureExt;
    use microsandbox_runtime::ipc::RuntimeSocketPaths;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::time::Duration;

    use microsandbox_control_client::{
        ControlClientError, ControlClientResult, ControlMode, ControlWelcome,
        DEFAULT_REQUEST_TIMEOUT, Delivery, ErrorKind, GetCapabilities, GetCpuState,
        VerifiedControlConnector,
    };
    use microsandbox_db::entity::{run, sandbox};
    use microsandbox_protocol::{codec, wire::Envelope};
    use microsandbox_protocol_client::{BoxFuture, BoxTransport};
    use sea_orm::{ActiveModelTrait, EntityTrait, Set};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::Notify;
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;

    use super::super::identity::{ProcessIdentity, ProcessStart};
    use super::super::registry::{ControlSessions, RuntimeKey};
    use super::super::session::LIVE_DISK_COMPACT_REQUEST_TIMEOUT;
    use crate::context::LocalContext;

    //--------------------------------------------------------------------------------------------------
    // Types
    //--------------------------------------------------------------------------------------------------

    struct GatedConnector {
        dials: AtomicUsize,
        blocked: AtomicBool,
        valid: AtomicBool,
        started: Notify,
        gate: Notify,
        peer_closed: Notify,
    }

    struct Fixture {
        root: tempfile::TempDir,
        backend: Arc<LocalContext>,
        sandbox_id: i32,
        run_id: i32,
        probes: Arc<AtomicUsize>,
        frames: Arc<AtomicUsize>,
        label_mode: Arc<AtomicUsize>,
        label_updates: Arc<AtomicUsize>,
        disconnect: CancellationToken,
        listener: tokio::task::JoinHandle<()>,
    }

    //--------------------------------------------------------------------------------------------------
    // Methods
    //--------------------------------------------------------------------------------------------------

    impl GatedConnector {
        fn new(blocked: bool) -> Arc<Self> {
            Arc::new(Self {
                dials: AtomicUsize::new(0),
                blocked: AtomicBool::new(blocked),
                valid: AtomicBool::new(true),
                started: Notify::new(),
                gate: Notify::new(),
                peer_closed: Notify::new(),
            })
        }
        fn release(&self) {
            self.blocked.store(false, Ordering::SeqCst);
            self.gate.notify_waiters();
        }
    }

    //--------------------------------------------------------------------------------------------------
    // Trait Implementations
    //--------------------------------------------------------------------------------------------------

    impl VerifiedControlConnector for GatedConnector {
        fn connect(&self, deadline: Instant) -> BoxFuture<'_, ControlClientResult<BoxTransport>> {
            Box::pin(async move {
                self.verify_session(deadline).await?;
                self.dials.fetch_add(1, Ordering::SeqCst);
                self.started.notify_one();
                struct Cancel<'a>(&'a Notify);
                impl Drop for Cancel<'_> {
                    fn drop(&mut self) {
                        self.0.notify_one();
                    }
                }
                let _cancel = Cancel(&self.peer_closed);
                while self.blocked.load(Ordering::SeqCst) {
                    self.gate.notified().await;
                }
                // A verified connector must reject replacement during a dial
                // as well as before it, just like the production runtime owner.
                self.verify_session(deadline).await?;
                let (client, mut peer) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut line = String::new();
                    BufReader::new(&mut peer)
                        .read_line(&mut line)
                        .await
                        .unwrap();
                    let _ = peer.write_all(b"{\"ok\":true,\"capabilities\":{\"cpu_resize\":true,\"memory_resize\":true,\"secrets_update\":false}}\n").await;
                });
                Ok(Box::new(client) as BoxTransport)
            })
        }
        fn verify_session(&self, _: Instant) -> BoxFuture<'_, ControlClientResult<()>> {
            Box::pin(async move {
                if self.valid.load(Ordering::SeqCst) {
                    Ok(())
                } else {
                    Err(ControlClientError::RuntimeChanged)
                }
            })
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.disconnect.cancel();
            self.listener.abort();
        }
    }

    //--------------------------------------------------------------------------------------------------
    // Functions
    //--------------------------------------------------------------------------------------------------

    fn key(sandbox_id: i32) -> RuntimeKey {
        RuntimeKey {
            sandbox_id,
            run_id: 1,
            pid: 1,
            start: ProcessStart(1, 1),
        }
    }

    async fn fixture(legacy: bool, stale: bool) -> Fixture {
        fixture_with_delay(legacy, stale, Duration::ZERO).await
    }

    async fn fixture_with_delay(legacy: bool, stale: bool, delay: Duration) -> Fixture {
        let root = tempfile::Builder::new()
            .prefix("msb-reg-")
            .tempdir_in("/tmp")
            .unwrap();
        let backend = Arc::new(crate::test_support::local_backend(
            crate::config::GlobalConfig {
                home: Some(root.path().to_path_buf()),
                ..Default::default()
            },
        ));
        let pools = backend.db().await.unwrap();
        let mut config = crate::SandboxConfig::default();
        config.spec.name = "control-fixture".into();
        let config = serde_json::to_string(&config).unwrap();
        let sandbox = sandbox::ActiveModel {
            name: Set("control-fixture".into()),
            config: Set(config.clone()),
            active_config: Set(Some(config)),
            status: Set(sandbox::SandboxStatus::Running),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let run = run::ActiveModel {
            sandbox_id: Set(sandbox.id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run::RunStatus::Running),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let paths = RuntimeSocketPaths::new(&backend.config().run_dir(), "control-fixture");
        let endpoint = if legacy {
            paths.legacy_control.clone()
        } else {
            paths.control.clone()
        };
        std::fs::create_dir_all(endpoint.parent().unwrap()).unwrap();
        if stale {
            std::fs::create_dir_all(&paths.canonical_dir).unwrap();
            drop(tokio::net::UnixListener::bind(paths.control).unwrap());
        }
        let listener = tokio::net::UnixListener::bind(endpoint).unwrap();
        let probes = Arc::new(AtomicUsize::new(0));
        let frames = Arc::new(AtomicUsize::new(0));
        let counted_probes = probes.clone();
        let counted_frames = frames.clone();
        let label_mode = Arc::new(AtomicUsize::new(0));
        let label_updates = Arc::new(AtomicUsize::new(0));
        let peer_label_mode = label_mode.clone();
        let peer_label_updates = label_updates.clone();
        let disconnect = CancellationToken::new();
        let peer_disconnect = disconnect.clone();
        let task = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let probes = counted_probes.clone();
                let frames = counted_frames.clone();
                let label_mode = peer_label_mode.clone();
                let label_updates = peer_label_updates.clone();
                let disconnect = peer_disconnect.clone();
                tokio::spawn(async move {
                    let mut socket = BufReader::new(socket);
                    let first = socket.fill_buf().await.unwrap().first().copied();
                    if first.is_none() {
                        return;
                    }
                    if first != Some(0) {
                        let mut line = String::new();
                        socket.read_line(&mut line).await.unwrap();
                        // Sandbox lookup inspects pause state before selecting a live mutation.
                        if line == "{\"op\":\"pause_state\"}\n" {
                            socket.get_mut().write_all(b"{\"ok\":true,\"pause\":{\"paused\":false,\"recovery_required\":false}}\n").await.unwrap();
                            return;
                        }
                        assert_eq!(line, "{\"op\":\"capabilities\"}\n");
                        probes.fetch_add(1, Ordering::SeqCst);
                        let protocols = if legacy {
                            ""
                        } else {
                            ",\"control_protocols\":[\"json\",\"cbor\"]"
                        };
                        let reply = format!(
                            "{{\"ok\":true,\"capabilities\":{{\"cpu_resize\":true,\"memory_resize\":true,\"secrets_update\":false}}{protocols}}}\n"
                        );
                        socket.get_mut().write_all(reply.as_bytes()).await.unwrap();
                    } else {
                        let hello = codec::read_raw_frame(&mut socket).await.unwrap();
                        let hello = Envelope::decode(&hello.body).unwrap().payload().unwrap();
                        let welcome = ControlWelcome::negotiate(&hello, 64).unwrap();
                        codec::write_raw_frame(
                            socket.get_mut(),
                            &Envelope::new(1, "control.welcome", &welcome)
                                .unwrap()
                                .frame(0, 1)
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                        if welcome.generation >= 4
                            && let Ok(cap_frame) = codec::read_raw_frame(&mut socket).await
                        {
                            let cap_req = Envelope::decode(&cap_frame.body).unwrap();
                            assert_eq!(cap_req.t, "control.capabilities");
                            let runtime_caps =
                                microsandbox_protocol::control::RuntimeCapabilities {
                                    cpu_resize: true,
                                    memory_resize: true,
                                    ..Default::default()
                                };
                            codec::write_raw_frame(
                                socket.get_mut(),
                                &Envelope::new(2, "control.capabilities.result", &runtime_caps)
                                    .unwrap()
                                    .frame(cap_frame.id, 1)
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        }
                        loop {
                            let frame = tokio::select! {
                                _ = disconnect.cancelled() => break,
                                frame = codec::read_raw_frame(&mut socket) => match frame {
                                    Ok(frame) => frame,
                                    Err(_) => break,
                                },
                            };
                            frames.fetch_add(1, Ordering::SeqCst);
                            let request = Envelope::decode(&frame.body).unwrap();
                            if request.t == microsandbox_protocol::labels::LABELS_REQUEST {
                                use microsandbox_protocol::control::{ControlError, ErrorEffect};
                                use microsandbox_protocol::labels::{
                                    LABELS_RESPONSE, LabelsRequest, LabelsResponse,
                                };
                                let mode = label_mode.load(Ordering::SeqCst);
                                let reply = match request.payload::<LabelsRequest>().unwrap() {
                                    LabelsRequest::Hello if mode > 0 => Envelope::new(
                                        2,
                                        LABELS_RESPONSE,
                                        &LabelsResponse::Supported {
                                            runtime_boot_id: "labels-boot".into(),
                                            config_delta: mode >= 5,
                                            caller_overrides_delta: false,
                                            guest_exec_defaults: false,
                                            exec_defaults: mode == 9,
                                        },
                                    )
                                    .unwrap(),
                                    LabelsRequest::Update { .. }
                                    | LabelsRequest::UpdateDelta { .. }
                                        if mode > 0 =>
                                    {
                                        let decoded = request.payload::<LabelsRequest>().unwrap();
                                        assert_eq!(
                                            matches!(decoded, LabelsRequest::UpdateDelta { .. }),
                                            mode >= 5
                                        );
                                        if mode == 9 {
                                            assert!(matches!(
                                                decoded,
                                                LabelsRequest::UpdateDelta {
                                                    exec_defaults: Some(_),
                                                    ..
                                                }
                                            ));
                                        }
                                        label_updates.fetch_add(1, Ordering::SeqCst);
                                        // Losing the reply after dispatch must not replay through
                                        // the catalog path or open a fresh mutation connection.
                                        if mode == 4 || mode == 8 {
                                            break;
                                        }
                                        if mode == 1 || mode == 5 || mode == 9 {
                                            Envelope::new(
                                                2,
                                                LABELS_RESPONSE,
                                                &LabelsResponse::Updated {
                                                    runtime_boot_id: "labels-boot".into(),
                                                    generation: 2,
                                                },
                                            )
                                            .unwrap()
                                        } else {
                                            Envelope::new(
                                                2,
                                                "control.error",
                                                &ControlError {
                                                    code: if mode == 3 || mode == 7 {
                                                        "unsupported_operation"
                                                    } else {
                                                        "configuration_outcome_unknown"
                                                    }
                                                    .into(),
                                                    message: "label update failure".into(),
                                                    effect: ErrorEffect::Unknown,
                                                },
                                            )
                                            .unwrap()
                                        }
                                    }
                                    _ => Envelope::new(
                                        2,
                                        "control.error",
                                        &ControlError::rejected(
                                            "unsupported_operation",
                                            "old peer",
                                        ),
                                    )
                                    .unwrap(),
                                };
                                codec::write_raw_frame(
                                    socket.get_mut(),
                                    &reply.frame(frame.id, 1).unwrap(),
                                )
                                .await
                                .unwrap();
                                continue;
                            }
                            let state = microsandbox_protocol::control::RuntimeState {
                                runtime_boot_id: "timeout-fixture".into(),
                                revision: 0,
                                lifecycle:
                                    microsandbox_protocol::control::RuntimeLifecycleState::Running,
                            };
                            if request.t == "control.runtime.state" {
                                codec::write_raw_frame(
                                    socket.get_mut(),
                                    &Envelope::new(3, "control.runtime.state", &state)
                                        .unwrap()
                                        .frame(frame.id, 1)
                                        .unwrap(),
                                )
                                .await
                                .unwrap();
                                continue;
                            }
                            if request.t == "control.pause.state" {
                                let reply = Envelope::new(
                                    2,
                                    "control.pause.state",
                                    &microsandbox_protocol::control::PauseState {
                                        paused: false,
                                        recovery_required: false,
                                        capture_unavailable: None,
                                    },
                                )
                                .unwrap();
                                codec::write_raw_frame(
                                    socket.get_mut(),
                                    &reply.frame(frame.id, 1).unwrap(),
                                )
                                .await
                                .unwrap();
                                continue;
                            }

                            let caps = microsandbox_protocol::control::Capabilities {
                                root_disk_grow: false,
                                cpu_resize: true,
                                memory_resize: true,
                                secrets_update: false,
                            };
                            let response = if request.t == "control.execute" {
                                let fence: microsandbox_protocol::control::FencedRequest =
                                    request.payload().unwrap();
                                assert_eq!(fence.runtime_boot_id, state.runtime_boot_id);
                                assert_eq!(fence.expected_revision, Some(state.revision));
                                let command = Envelope::decode(&fence.command).unwrap();
                                assert_eq!(command.t, "control.capabilities");
                                Envelope::new(
                                    3,
                                    "control.execute.result",
                                    &microsandbox_protocol::control::FencedResult {
                                        request_id: fence.request_id,
                                        runtime: state,
                                        response: Envelope::new(
                                            2,
                                            "control.capabilities.result",
                                            &caps,
                                        )
                                        .unwrap()
                                        .encode()
                                        .unwrap(),
                                    },
                                )
                                .unwrap()
                            } else {
                                assert_eq!(request.t, "control.capabilities");
                                Envelope::new(1, "control.capabilities.result", &caps).unwrap()
                            };
                            tokio::time::sleep(delay).await;
                            let _ = codec::write_raw_frame(
                                socket.get_mut(),
                                &response.frame(frame.id, 1).unwrap(),
                            )
                            .await;
                        }
                    }
                });
            }
        });
        Fixture {
            root,
            backend,
            sandbox_id: sandbox.id,
            run_id: run.id,
            probes,
            frames,
            label_mode,
            label_updates,
            disconnect,
            listener: task,
        }
    }

    //--------------------------------------------------------------------------------------------------
    // Tests
    //--------------------------------------------------------------------------------------------------

    #[tokio::test]
    async fn older_label_peers_keep_catalog_updates_and_remain_usable() {
        for legacy in [true, false] {
            let fixture = fixture(legacy, false).await;
            let session = fixture
                .backend
                .control_session("control-fixture")
                .await
                .unwrap()
                .unwrap();
            assert!(session.label_update_owner().await.unwrap().is_none());
            let plan = crate::sandbox::SandboxModificationBuilder::new(
                fixture.backend.clone(),
                "control-fixture",
            )
            .label("team", "compat")
            .apply()
            .await
            .unwrap();
            assert!(plan.applied);
            assert_eq!(fixture.label_updates.load(Ordering::SeqCst), 0);
            let row = sandbox::Entity::find_by_id(fixture.sandbox_id)
                .one(fixture.backend.db().await.unwrap().read())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(row.active_config.as_ref().unwrap())
                    .unwrap()["labels"]["team"],
                "compat"
            );
            assert!(session.request(&GetCapabilities).await.unwrap().cpu_resize);
        }
    }

    #[tokio::test]
    async fn dispatched_label_failures_never_fall_back_to_catalog_writes() {
        for mode in [2, 3, 4, 6, 7, 8] {
            let fixture = fixture(false, false).await;
            fixture.label_mode.store(mode, Ordering::SeqCst);
            let before = sandbox::Entity::find_by_id(fixture.sandbox_id)
                .one(fixture.backend.db().await.unwrap().read())
                .await
                .unwrap()
                .unwrap();
            let error = crate::sandbox::SandboxModificationBuilder::new(
                fixture.backend.clone(),
                "control-fixture",
            )
            .label("team", "must-not-write")
            .apply()
            .await
            .unwrap_err();
            assert!(matches!(error, crate::MicrosandboxError::ControlClient(_)));
            let after = sandbox::Entity::find_by_id(fixture.sandbox_id)
                .one(fixture.backend.db().await.unwrap().read())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(before.config, after.config);
            assert_eq!(before.active_config, after.active_config);
            assert_eq!(fixture.label_updates.load(Ordering::SeqCst), 1);
            assert_eq!(fixture.probes.load(Ordering::SeqCst), 1);
        }
    }

    const LABEL_MODE_DELTA_ONLY: usize = 5;
    const LABEL_MODE_DELTA_WITH_EXEC_DEFAULTS: usize = 9;

    #[tokio::test]
    async fn live_env_and_mixed_updates_route_through_runtime_when_exec_defaults_supported() {
        let fixture = fixture(false, false).await;
        fixture
            .label_mode
            .store(LABEL_MODE_DELTA_WITH_EXEC_DEFAULTS, Ordering::SeqCst);
        let before = sandbox::Entity::find_by_id(fixture.sandbox_id)
            .one(fixture.backend.db().await.unwrap().read())
            .await
            .unwrap()
            .unwrap();
        crate::sandbox::SandboxModificationBuilder::new(fixture.backend.clone(), "control-fixture")
            .env("MODE", "live")
            .apply()
            .await
            .unwrap();
        crate::sandbox::SandboxModificationBuilder::new(fixture.backend.clone(), "control-fixture")
            .label("team", "core")
            .env("MIXED", "ok")
            .apply()
            .await
            .unwrap();
        assert_eq!(fixture.label_updates.load(Ordering::SeqCst), 2);
        let after = sandbox::Entity::find_by_id(fixture.sandbox_id)
            .one(fixture.backend.db().await.unwrap().read())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.active_config, after.active_config);

        let legacy = fixture_without_exec_defaults().await;
        crate::sandbox::SandboxModificationBuilder::new(legacy.backend.clone(), "control-fixture")
            .label("team", "core")
            .env("MIXED", "ok")
            .apply()
            .await
            .unwrap();
        assert_eq!(legacy.label_updates.load(Ordering::SeqCst), 0);
        let after = sandbox::Entity::find_by_id(legacy.sandbox_id)
            .one(legacy.backend.db().await.unwrap().read())
            .await
            .unwrap()
            .unwrap();
        let active: crate::SandboxConfig =
            serde_json::from_str(after.active_config.as_deref().unwrap()).unwrap();
        assert_eq!(
            active.spec.labels.get("team").map(String::as_str),
            Some("core")
        );
        assert!(
            active
                .spec
                .env
                .contains(&microsandbox_types::EnvVar::new("MIXED", "ok"))
        );
    }

    async fn fixture_without_exec_defaults() -> Fixture {
        let fixture = fixture(false, false).await;
        fixture
            .label_mode
            .store(LABEL_MODE_DELTA_ONLY, Ordering::SeqCst);
        fixture
    }

    #[tokio::test]
    async fn capture_retains_extended_timeout_with_and_without_supervisor_fencing() {
        for supervised in [false, true] {
            let fixture = fixture_with_delay(false, false, Duration::from_secs(45)).await;
            let session = fixture
                .backend
                .control_session("control-fixture")
                .await
                .unwrap()
                .unwrap();
            // Pause only after filesystem/database setup; advance the in-memory request wait.
            tokio::time::pause();
            let operation = tokio::spawn(async move {
                if supervised {
                    crate::supervisor::with_effect_scope(
                        [1; 16],
                        vec![2; 16],
                        session.capture(&GetCapabilities),
                    )
                    .await
                } else {
                    session.capture(&GetCapabilities).await
                }
            });
            let expected_frames = if supervised { 2 } else { 1 };
            while fixture.frames.load(Ordering::SeqCst) < expected_frames {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(Duration::from_secs(31)).await;
            assert!(
                !operation.is_finished(),
                "capture used the ordinary 30-second timeout"
            );
            tokio::time::advance(Duration::from_secs(15)).await;
            assert!(operation.await.unwrap().unwrap().cpu_resize);
            tokio::time::resume();
        }
    }

    #[tokio::test]
    async fn shared_setup_survives_one_cancelled_waiter() {
        let registry = Arc::new(ControlSessions::default());
        let connector = GatedConnector::new(true);
        let mut waiters = Vec::new();
        for _ in 0..12 {
            let registry = registry.clone();
            let connector = connector.clone();
            waiters.push(tokio::spawn(async move {
                registry.get(key(1), connector).await
            }));
        }
        connector.started.notified().await;
        tokio::task::yield_now().await;
        waiters.pop().unwrap().abort();
        connector.release();
        for waiter in waiters {
            assert!(waiter.await.unwrap().is_ok());
        }
        assert_eq!(connector.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn last_cancelled_waiter_cancels_setup_and_a_later_operation_starts_fresh() {
        let registry = Arc::new(ControlSessions::default());
        let connector = GatedConnector::new(true);
        let other = registry.clone();
        let dialer = connector.clone();
        let waiter = tokio::spawn(async move { other.get(key(1), dialer).await });
        connector.started.notified().await;
        waiter.abort();
        let _ = waiter.await;
        tokio::time::timeout(Duration::from_secs(1), connector.peer_closed.notified())
            .await
            .unwrap();
        connector.release();
        registry.get(key(1), connector.clone()).await.unwrap();
        assert_eq!(connector.dials.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn capacity_never_evicts_a_valid_session_and_invalid_entries_are_reclaimed() {
        let registry = ControlSessions::with_limit(1);
        let first = GatedConnector::new(false);
        let handle = registry.get(key(1), first.clone()).await.unwrap();
        let next = GatedConnector::new(false);
        let error = registry.get(key(2), next.clone()).await.err().unwrap();
        assert!(
            matches!(&*error, ControlClientError::Client(error) if error.kind == ErrorKind::Capacity)
        );
        assert_eq!(next.dials.load(Ordering::SeqCst), 0);
        first.valid.store(false, Ordering::SeqCst);
        registry.get(key(2), next.clone()).await.unwrap();
        let error = handle.request(&GetCapabilities).await.unwrap_err();
        assert!(matches!(&*error, ControlClientError::RuntimeChanged));
        assert_eq!(error.delivery(), Delivery::NotSent);
    }

    #[tokio::test]
    async fn delayed_old_run_lookup_does_not_cancel_the_current_run_or_its_waiters() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let registry = ControlSessions::default();
            let current = GatedConnector::new(false);
            let current_key = RuntimeKey {
                run_id: 2,
                ..key(1)
            };
            let session = registry.get(current_key, current.clone()).await.unwrap();
            current.started.notified().await;

            // An operation is already waiting for a fresh JSON connection to
            // the current run. A delayed lookup still carries the previous
            // run key captured before the runtime was replaced.
            current.blocked.store(true, Ordering::SeqCst);
            let active = session.clone();
            let pending = tokio::spawn(async move { active.request(&GetCapabilities).await });
            current.started.notified().await;
            let previous = GatedConnector::new(false);
            previous.valid.store(false, Ordering::SeqCst);
            let error = registry.get(key(1), previous).await.err().unwrap();
            assert!(matches!(&*error, ControlClientError::RuntimeChanged));
            assert!(!session.entry.invalidated.is_cancelled());

            current.release();
            assert!(pending.await.unwrap().unwrap().cpu_resize);
            let reused = registry.get(current_key, current.clone()).await.unwrap();
            assert!(Arc::ptr_eq(&session.entry, &reused.entry));
            assert_eq!(current.dials.load(Ordering::SeqCst), 2);
        })
        .await
        .expect("delayed lookup regression deadline");
    }

    #[tokio::test]
    async fn delayed_old_run_lookup_does_not_cancel_current_setup() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let registry = Arc::new(ControlSessions::default());
            let current = GatedConnector::new(true);
            let current_key = RuntimeKey {
                run_id: 2,
                ..key(1)
            };
            let owner = registry.clone();
            let dialer = current.clone();
            let pending = tokio::spawn(async move { owner.get(current_key, dialer).await });
            current.started.notified().await;

            // Keep the current run's discovery suspended while the obsolete
            // caller arrives, then prove that the original setup still wins.
            let previous = GatedConnector::new(false);
            previous.valid.store(false, Ordering::SeqCst);
            let error = registry.get(key(1), previous.clone()).await.err().unwrap();
            assert!(matches!(&*error, ControlClientError::RuntimeChanged));
            assert_eq!(previous.dials.load(Ordering::SeqCst), 0);

            current.release();
            let session = pending.await.unwrap().unwrap();
            let reused = registry.get(current_key, current.clone()).await.unwrap();
            assert!(Arc::ptr_eq(&session.entry, &reused.entry));
            assert_eq!(current.dials.load(Ordering::SeqCst), 1);
        })
        .await
        .expect("delayed lookup during setup deadline");
    }

    #[tokio::test]
    async fn verified_dead_run_is_reclaimed_for_its_replacement_at_capacity() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let registry = ControlSessions::with_limit(1);
            let previous = GatedConnector::new(false);
            let stale = registry.get(key(1), previous.clone()).await.unwrap();
            previous.valid.store(false, Ordering::SeqCst);

            let current = GatedConnector::new(false);
            let current_key = RuntimeKey {
                run_id: 2,
                ..key(1)
            };
            let session = registry.get(current_key, current.clone()).await.unwrap();
            assert!(stale.entry.invalidated.is_cancelled());
            let error = stale.request(&GetCapabilities).await.unwrap_err();
            assert!(matches!(&*error, ControlClientError::RuntimeChanged));
            assert_eq!(error.delivery(), Delivery::NotSent);
            assert_eq!(previous.dials.load(Ordering::SeqCst), 1);
            assert!(session.request(&GetCapabilities).await.unwrap().cpu_resize);
        })
        .await
        .expect("replacement at capacity deadline");
    }

    #[tokio::test]
    async fn real_legacy_peer_and_stale_canonical_path_use_verified_fresh_json_connections() {
        let fixture = fixture(true, true).await;
        for _ in 0..3 {
            let session = fixture
                .backend
                .control_session("control-fixture")
                .await
                .unwrap()
                .unwrap();
            assert!(session.request(&GetCapabilities).await.unwrap().cpu_resize);
        }
        assert_eq!(fixture.probes.load(Ordering::SeqCst), 4); // One discovery plus three operations.
    }

    #[tokio::test]
    async fn real_framed_peer_reuses_one_setup_across_temporary_sdk_handles() {
        let fixture = fixture(false, false).await;
        let mut requests = Vec::new();
        for _ in 0..16 {
            let backend = fixture.backend.clone();
            requests.push(tokio::spawn(async move {
                backend
                    .control_session("control-fixture")
                    .await
                    .unwrap()
                    .unwrap()
                    .request(&GetCapabilities)
                    .await
                    .unwrap()
            }));
        }
        for request in requests {
            assert!(request.await.unwrap().memory_resize);
        }
        assert_eq!(fixture.probes.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.frames.load(Ordering::SeqCst), 16);
    }

    #[tokio::test]
    async fn paused_runtime_preserves_retained_and_fresh_control_sessions() {
        for legacy in [false, true] {
            let fixture = fixture(legacy, false).await;
            let retained = fixture
                .backend
                .control_session("control-fixture")
                .await
                .unwrap()
                .unwrap();
            let pools = fixture.backend.db().await.unwrap();
            for status in [
                sandbox::SandboxStatus::Paused,
                sandbox::SandboxStatus::Running,
            ] {
                sandbox::ActiveModel {
                    id: Set(fixture.sandbox_id),
                    status: Set(status),
                    ..Default::default()
                }
                .update(pools.write())
                .await
                .unwrap();

                // Pause changes guest execution, not the runtime's run or process identity.
                assert!(retained.request(&GetCapabilities).await.unwrap().cpu_resize);
                let fresh = fixture
                    .backend
                    .control_session("control-fixture")
                    .await
                    .unwrap()
                    .unwrap();
                assert!(Arc::ptr_eq(&retained.entry, &fresh.entry));
                assert!(fresh.request(&GetCapabilities).await.unwrap().memory_resize);
            }
            assert_eq!(
                fixture.probes.load(Ordering::SeqCst),
                if legacy { 5 } else { 1 }
            );
            assert_eq!(
                fixture.frames.load(Ordering::SeqCst),
                if legacy { 0 } else { 4 }
            );
        }
    }

    #[tokio::test]
    async fn nonresident_sandbox_states_still_reject_control_before_dispatch() {
        for status in [
            sandbox::SandboxStatus::Created,
            sandbox::SandboxStatus::Starting,
            sandbox::SandboxStatus::Stopped,
            sandbox::SandboxStatus::Crashed,
        ] {
            let fixture = fixture(false, false).await;
            let retained = fixture
                .backend
                .control_session("control-fixture")
                .await
                .unwrap()
                .unwrap();
            let pools = fixture.backend.db().await.unwrap();
            sandbox::ActiveModel {
                id: Set(fixture.sandbox_id),
                status: Set(status),
                ..Default::default()
            }
            .update(pools.write())
            .await
            .unwrap();

            let error = retained.request(&GetCapabilities).await.unwrap_err();
            assert!(matches!(&*error, ControlClientError::RuntimeChanged));
            assert_eq!(error.delivery(), Delivery::NotSent);
            assert!(
                fixture
                    .backend
                    .control_session("control-fixture")
                    .await
                    .is_err()
            );
            assert_eq!(fixture.probes.load(Ordering::SeqCst), 1);
            assert_eq!(fixture.frames.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn idle_framed_disconnect_releases_the_registry_entry_without_another_lookup() {
        let fixture = fixture(false, false).await;
        let session = fixture
            .backend
            .control_session("control-fixture")
            .await
            .unwrap()
            .unwrap();
        let entry = Arc::downgrade(&session.entry);
        fixture.disconnect.cancel();
        tokio::time::timeout(
            Duration::from_secs(1),
            session.entry.invalidated.cancelled(),
        )
        .await
        .unwrap();
        drop(session);
        tokio::time::timeout(Duration::from_secs(1), async {
            while entry.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn run_replacement_with_the_same_pid_invalidates_prepared_operations() {
        for status in [
            sandbox::SandboxStatus::Running,
            sandbox::SandboxStatus::Paused,
        ] {
            let fixture = fixture(false, false).await;
            let session = fixture
                .backend
                .control_session("control-fixture")
                .await
                .unwrap()
                .unwrap();
            let pools = fixture.backend.db().await.unwrap();
            sandbox::ActiveModel {
                id: Set(fixture.sandbox_id),
                status: Set(status),
                ..Default::default()
            }
            .update(pools.write())
            .await
            .unwrap();
            run::ActiveModel {
                id: Set(fixture.run_id),
                status: Set(run::RunStatus::Terminated),
                ..Default::default()
            }
            .update(pools.write())
            .await
            .unwrap();
            run::ActiveModel {
                sandbox_id: Set(fixture.sandbox_id),
                pid: Set(Some(std::process::id() as i32)),
                status: Set(run::RunStatus::Running),
                ..Default::default()
            }
            .insert(pools.write())
            .await
            .unwrap();
            let error = session.request(&GetCapabilities).await.unwrap_err();
            assert!(matches!(&*error, ControlClientError::RuntimeChanged));
            assert_eq!(fixture.frames.load(Ordering::SeqCst), 0);
            fixture
                .backend
                .control_session("control-fixture")
                .await
                .unwrap()
                .unwrap()
                .request(&GetCapabilities)
                .await
                .unwrap();
            assert_eq!(fixture.probes.load(Ordering::SeqCst), 2);
        }
    }

    #[tokio::test]
    async fn recording_a_live_result_compares_both_the_run_and_active_snapshot_atomically() {
        let fixture = fixture(false, false).await;
        let pools = fixture.backend.db().await.unwrap();
        let registry = ControlSessions::default();
        // An affirmative verifier models the point just after OS/run validation.
        // Changes below must still be rejected by the atomic database write.
        let session = registry
            .get(
                RuntimeKey {
                    sandbox_id: fixture.sandbox_id,
                    run_id: fixture.run_id,
                    pid: std::process::id() as i32,
                    start: ProcessStart(1, 1),
                },
                GatedConnector::new(false),
            )
            .await
            .unwrap();
        let before = sandbox::Entity::find_by_id(fixture.sandbox_id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap()
            .active_config;
        let mut active: crate::SandboxConfig =
            serde_json::from_str(before.as_deref().unwrap()).unwrap();
        active.spec.resources.cpus = 2;
        let accepted = session
            .persist_active_config(pools.write(), before.as_deref(), &active)
            .await
            .unwrap();

        // A modifier holding the original snapshot cannot erase the accepted CPU
        // change while recording its independent memory change.
        active.spec.resources.memory_mib += 256;
        let error = session
            .persist_active_config(pools.write(), before.as_deref(), &active)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::MicrosandboxError::ControlStateChanged
        ));

        // Even if the prior row still says Running, a newer run wins. Keeping
        // the same PID also proves the guard is not just a PID comparison.
        run::ActiveModel {
            sandbox_id: Set(fixture.sandbox_id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run::RunStatus::Running),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let error = session
            .persist_active_config(pools.write(), Some(&accepted), &active)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::MicrosandboxError::ControlStateChanged
        ));
        let after = sandbox::Entity::find_by_id(fixture.sandbox_id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.active_config.as_deref(), Some(accepted.as_str()));
    }

    #[tokio::test]
    async fn connected_peer_must_match_the_recorded_runtime_pid() {
        let fixture = fixture(true, false).await;
        let mut child = tokio::process::Command::new("sh")
            .args(["-c", "exec sleep 30"])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        run::ActiveModel {
            id: Set(fixture.run_id),
            pid: Set(Some(child.id().unwrap() as i32)),
            ..Default::default()
        }
        .update(fixture.backend.db().await.unwrap().write())
        .await
        .unwrap();
        let error = fixture
            .backend
            .control_session("control-fixture")
            .await
            .err()
            .unwrap();
        assert!(
            matches!(error, crate::MicrosandboxError::ControlClient(error) if matches!(&*error, ControlClientError::RuntimeChanged))
        );
        assert_eq!(fixture.probes.load(Ordering::SeqCst), 0);
        child.kill().await.unwrap();
    }

    #[tokio::test]
    async fn configured_homes_never_share_discovery_even_with_equal_run_keys() {
        let first = fixture(false, false).await;
        let second = fixture(false, false).await;
        assert_ne!(first.root.path(), second.root.path());
        for fixture in [&first, &second] {
            fixture
                .backend
                .control_session("control-fixture")
                .await
                .unwrap()
                .unwrap()
                .request(&GetCapabilities)
                .await
                .unwrap();
            assert_eq!(fixture.probes.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn process_birth_identity_rejects_an_exited_child() {
        let mut child = tokio::process::Command::new("sh")
            .args(["-c", "exec sleep 30"])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let identity = ProcessIdentity::capture(pid).unwrap();
        identity.verify().unwrap();
        child.kill().await.unwrap();
        let error = identity.verify().unwrap_err();
        assert!(
            matches!(error, ControlClientError::RuntimeChanged),
            "{error:?}"
        );
        assert_eq!(error.delivery(), Delivery::NotSent);
        let error = ProcessIdentity::capture(pid).err().unwrap();
        assert!(
            matches!(error, ControlClientError::RuntimeChanged),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn registry_drop_closes_handles_that_outlive_the_backend() {
        let registry = ControlSessions::default();
        let connector = GatedConnector::new(false);
        let session = registry.get(key(1), connector.clone()).await.unwrap();
        drop(registry);
        let error = session.request(&GetCapabilities).await.unwrap_err();
        assert!(matches!(&*error, ControlClientError::RuntimeChanged));
        assert_eq!(connector.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn replacing_the_database_file_invalidates_cached_connections_before_io() {
        let fixture = fixture(false, false).await;
        let session = fixture
            .backend
            .control_session("control-fixture")
            .await
            .unwrap()
            .unwrap();
        let path = fixture
            .root
            .path()
            .join(microsandbox_utils::DB_SUBDIR)
            .join(microsandbox_utils::DB_FILENAME);
        std::fs::rename(&path, path.with_extension("original")).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        assert!(session.request(&GetCapabilities).await.is_err());
        assert!(
            fixture
                .backend
                .control_session("control-fixture")
                .await
                .is_err()
        );
        assert_eq!(fixture.frames.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn reading_discovery_capabilities_never_opens_another_json_exchange() {
        let fixture = fixture(true, false).await;
        for _ in 0..12 {
            let session = fixture
                .backend
                .control_session("control-fixture")
                .await
                .unwrap()
                .unwrap();
            assert!(session.capabilities().cpu_resize);
            assert_eq!(
                session.mode(),
                microsandbox_control_client::ControlMode::Json
            );
        }
        assert_eq!(fixture.probes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    #[ignore = "requires a running pre-control release and MSB_CONTROL_TEST_HOME/NAME"]
    async fn live_sdk_missing_control_preserves_guest_execution() {
        let home = std::env::var("MSB_CONTROL_TEST_HOME").unwrap();
        let name = std::env::var("MSB_CONTROL_TEST_NAME").unwrap();
        let local = Arc::new(LocalContext::builder().home(home).build().unwrap());
        // This checks the backend's real endpoint discovery, not a fake server
        // returning disabled capabilities. The historical VM stays running.
        assert!(local.control_session(&name).await.unwrap().is_none());
        let backend: Arc<dyn crate::context::Context> = local;
        async {
            let destination: std::sync::Arc<dyn crate::Context> = backend;

            let sandbox = destination
                .sandbox_ops()
                .get(destination.clone(), &name)
                .await
                .unwrap()
                .connect()
                .await
                .unwrap();
            let output = sandbox
                .exec(
                    "sh",
                    ["-c", "printf no-control-exec; printf no-control-stderr >&2"],
                )
                .await
                .unwrap();
            assert!(output.status().success);
            assert_eq!(output.stdout().unwrap(), "no-control-exec");
            assert_eq!(output.stderr().unwrap(), "no-control-stderr");
        }
        .await;
    }

    #[tokio::test]
    #[ignore = "requires an existing stopped disposable sandbox, MSB_PATH and MSB_LIBKRUNFW_PATH, plus MSB_CONTROL_TEST_HOME/NAME/MODE"]
    async fn live_sdk_launches_the_selected_runtime_and_executes() {
        let home = std::env::var("MSB_CONTROL_TEST_HOME").unwrap();
        let name = std::env::var("MSB_CONTROL_TEST_NAME").unwrap();
        let mode = std::env::var("MSB_CONTROL_TEST_MODE").unwrap();
        let local = Arc::new(LocalContext::builder().home(home).build().unwrap());
        let selected = crate::setup::resolve_runtime(local.config()).unwrap();
        assert_eq!(
            selected.msb_path,
            std::path::PathBuf::from(std::env::var("MSB_PATH").unwrap())
        );
        assert_eq!(
            selected.libkrunfw_path,
            std::path::PathBuf::from(std::env::var("MSB_LIBKRUNFW_PATH").unwrap())
        );
        let backend: Arc<dyn crate::context::Context> = local.clone();
        async {
            let destination: std::sync::Arc<dyn crate::Context> = backend;

            let handle = destination
                .sandbox_ops()
                .get(destination.clone(), &name)
                .await
                .unwrap();
            let sandbox = if std::env::var("MSB_CONTROL_TEST_ATTACHED").as_deref() == Ok("1") {
                handle.start().await
            } else {
                handle.start_detached().await
            }
            .expect("SDK launch of selected runtime");
            let result = std::panic::AssertUnwindSafe(async {
                let session = local.control_session(&name).await?;
                if mode == "none" {
                    assert!(session.is_none());
                } else {
                    let session = session.as_ref().unwrap();
                    assert_eq!(
                        session.mode(),
                        if mode == "json" {
                            microsandbox_control_client::ControlMode::Json
                        } else {
                            microsandbox_control_client::ControlMode::Framed
                        }
                    );
                }
                let output = sandbox
                    .exec(
                        "sh",
                        ["-c", "printf sdk-launch-ok; printf sdk-launch-stderr >&2"],
                    )
                    .await?;
                assert!(output.status().success);
                assert_eq!(output.stdout().unwrap(), "sdk-launch-ok");
                assert_eq!(output.stderr().unwrap(), "sdk-launch-stderr");
                if let Some(session) = session {
                    session
                        .request(&GetCapabilities)
                        .await
                        .map_err(crate::MicrosandboxError::ControlClient)?;
                }
                Ok::<(), crate::MicrosandboxError>(())
            })
            .catch_unwind()
            .await;
            // Cleanup remains a separately initiated action even on assertion
            // failure. Never replay a failed control request into another run.
            sandbox.stop().await.expect("stop launched fixture");
            result.unwrap().unwrap();
        }
        .await;
    }

    #[tokio::test]
    #[ignore = "requires a running disposable VM with at least two possible CPUs and MSB_CONTROL_TEST_HOME/NAME"]
    async fn live_sdk_restart_does_not_retarget_a_stale_control_session() {
        let home = std::env::var("MSB_CONTROL_TEST_HOME").unwrap();
        let name = std::env::var("MSB_CONTROL_TEST_NAME").unwrap();
        let local = Arc::new(LocalContext::builder().home(home).build().unwrap());
        let backend: Arc<dyn crate::context::Context> = local.clone();
        async {
            let destination: std::sync::Arc<dyn crate::Context> = backend;

            let stale = local.control_session(&name).await.unwrap().unwrap();
            let previous = stale.entry.key;
            let endpoints = local.agent_socket_paths(&name);
            destination
                .sandbox_ops()
                .get(destination.clone(), &name)
                .await
                .unwrap()
                .stop()
                .await
                .unwrap();
            let replacement = destination
                .sandbox_ops()
                .get(destination.clone(), &name)
                .await
                .unwrap()
                .start_detached()
                .await
                .unwrap();
            let result = std::panic::AssertUnwindSafe(async {
                let current = local.control_session(&name).await?.unwrap();
                assert_ne!(previous, current.entry.key);
                assert_ne!(previous.run_id, current.entry.key.run_id);
                assert!(!Arc::ptr_eq(&stale.entry, &current.entry));
                assert_eq!(endpoints, local.agent_socket_paths(&name));
                let before = current
                    .request(&microsandbox_control_client::GetCpuState)
                    .await
                    .map_err(crate::MicrosandboxError::ControlClient)?;
                assert!(before.possible >= 2);
                let other = if before.requested_online == 1 { 2 } else { 1 };
                // The socket pathname is reused, but a prepared handle still
                // belongs to the old run. It must send nothing to its successor.
                let error = stale
                    .request(&microsandbox_control_client::SetCpuTarget::new(other))
                    .await
                    .unwrap_err();
                assert!(matches!(&*error, ControlClientError::RuntimeChanged));
                assert_eq!(error.delivery(), Delivery::NotSent);
                assert_eq!(
                    current
                        .request(&microsandbox_control_client::GetCpuState)
                        .await
                        .map_err(crate::MicrosandboxError::ControlClient)?
                        .requested_online,
                    before.requested_online
                );
                // A separately prepared operation can use the new run, and
                // its accepted mutation is explicitly restored before cleanup.
                let accepted = current
                    .request(&microsandbox_control_client::SetCpuTarget::new(other))
                    .await
                    .map_err(crate::MicrosandboxError::ControlClient)?;
                assert_eq!(accepted.requested_online, other);
                current
                    .request(&microsandbox_control_client::SetCpuTarget::new(
                        before.requested_online,
                    ))
                    .await
                    .map_err(crate::MicrosandboxError::ControlClient)?;
                println!(
                    "control restart: run {} / PID {} -> run {} / PID {}; stale delivery NotSent",
                    previous.run_id, previous.pid, current.entry.key.run_id, current.entry.key.pid
                );
                Ok::<(), crate::MicrosandboxError>(())
            })
            .catch_unwind()
            .await;
            replacement.stop().await.expect("stop replacement fixture");
            result.unwrap().unwrap();
        }
        .await;
    }

    #[tokio::test]
    #[ignore = "requires MSB_CONTROL_TEST_HOME, MSB_CONTROL_TEST_NAME, MSB_CONTROL_TEST_MODE for a disposable running VM"]
    async fn live_sdk_modification_uses_verified_control_and_restores_resources() {
        let home = std::env::var("MSB_CONTROL_TEST_HOME").unwrap();
        let name = std::env::var("MSB_CONTROL_TEST_NAME").unwrap();
        let mode = std::env::var("MSB_CONTROL_TEST_MODE").unwrap();
        let local = Arc::new(LocalContext::builder().home(home).build().unwrap());
        let connection = local.control_session(&name).await.unwrap().unwrap();
        assert_eq!(
            connection.mode(),
            if mode == "json" {
                microsandbox_control_client::ControlMode::Json
            } else {
                microsandbox_control_client::ControlMode::Framed
            }
        );
        let backend: Arc<dyn crate::context::Context> = local;
        async {
            let destination: std::sync::Arc<dyn crate::Context> = backend;

            let sandbox = destination
                .sandbox_ops()
                .get(destination.clone(), &name)
                .await
                .unwrap();
            let before = sandbox.config().unwrap();
            let active = sandbox.active_config().unwrap().unwrap();
            let max_cpus = active.spec.resources.max_cpus;
            let max_memory = active.spec.resources.max_memory_mib;
            let result = std::panic::AssertUnwindSafe(async {
                let plan = sandbox
                    .modify()
                    .cpus(max_cpus)
                    .memory(crate::size::SizeExt::mib(max_memory))
                    .dry_run()
                    .await?;
                assert!(!plan.applied);
                let applied = sandbox
                    .modify()
                    .cpus(max_cpus)
                    .memory(crate::size::SizeExt::mib(max_memory))
                    .apply()
                    .await?;
                assert!(applied.applied);
                let after = destination
                    .sandbox_ops()
                    .get(destination.clone(), &name)
                    .await?;
                assert_eq!(after.config()?.spec.resources.cpus, max_cpus);
                assert_eq!(after.config()?.spec.resources.memory_mib, max_memory);
                let active = after.active_config()?.unwrap();
                assert_eq!(active.spec.resources.cpus, max_cpus);
                assert_eq!(active.spec.resources.memory_mib, max_memory);
                let state = connection
                    .request(&microsandbox_control_client::GetCpuState)
                    .await
                    .map_err(crate::MicrosandboxError::ControlClient)?;
                assert_eq!(state.requested_online, u32::from(max_cpus));
                tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        let cpu = connection
                            .request(&microsandbox_control_client::GetCpuState)
                            .await
                            .map_err(crate::MicrosandboxError::ControlClient)?;
                        let memory = connection
                            .request(&microsandbox_control_client::GetMemoryState)
                            .await
                            .map_err(crate::MicrosandboxError::ControlClient)?;
                        if cpu.actual_online == u32::from(max_cpus)
                            && memory.current_mib >= u64::from(max_memory)
                        {
                            return Ok::<(), crate::MicrosandboxError>(());
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                })
                .await
                .map_err(|_| {
                    crate::MicrosandboxError::Runtime(
                        "live fixture did not converge within ten seconds".into(),
                    )
                })??;
                Ok::<(), crate::MicrosandboxError>(())
            })
            .catch_unwind()
            .await;
            // A separately initiated cleanup explicitly restores the fixture's
            // original desired values even when the preceding operation failed.
            let restore = destination
                .sandbox_ops()
                .get(destination.clone(), &name)
                .await
                .unwrap();
            restore
                .modify()
                .cpus(before.spec.resources.cpus)
                .memory(crate::size::SizeExt::mib(before.spec.resources.memory_mib))
                .apply()
                .await
                .unwrap();
            result.unwrap().unwrap();
        }
        .await;
    }

    async fn seed_compaction_endpoint(
        legacy: bool,
    ) -> (
        tempfile::TempDir,
        Arc<LocalContext>,
        tokio::net::UnixListener,
    ) {
        let root = tempfile::Builder::new()
            .prefix("msb-compact-to-")
            .tempdir_in("/tmp")
            .unwrap();
        let backend = Arc::new(crate::test_support::local_backend(
            crate::config::GlobalConfig {
                home: Some(root.path().to_path_buf()),
                ..Default::default()
            },
        ));
        let pools = backend.db().await.unwrap();
        let mut config = crate::SandboxConfig::default();
        config.spec.name = "compact-timeout".into();
        let config = serde_json::to_string(&config).unwrap();
        let sandbox = sandbox::ActiveModel {
            name: Set("compact-timeout".into()),
            config: Set(config.clone()),
            active_config: Set(Some(config)),
            status: Set(sandbox::SandboxStatus::Running),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        run::ActiveModel {
            sandbox_id: Set(sandbox.id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run::RunStatus::Running),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let paths = RuntimeSocketPaths::new(&backend.config().run_dir(), "compact-timeout");
        let endpoint = if legacy {
            paths.legacy_control
        } else {
            paths.control
        };
        std::fs::create_dir_all(endpoint.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(endpoint).unwrap();
        (root, backend, listener)
    }

    #[tokio::test]
    async fn compact_disks_outlasts_default_request_timeout_while_ordinary_rpcs_keep_it() {
        use microsandbox_types::{DiskCompactionResult, DiskCompactionTarget};

        let (_root, backend, listener) = seed_compaction_endpoint(false).await;
        let server = tokio::spawn(async move {
            let (caps_stream, _) = listener.accept().await.unwrap();
            let mut caps_stream = BufReader::new(caps_stream);
            let mut line = String::new();
            caps_stream.read_line(&mut line).await.unwrap();
            assert_eq!(line, "{\"op\":\"capabilities\"}\n");
            caps_stream
                .get_mut()
                .write_all(
                    br#"{"ok":true,"capabilities":{"disk_compact_owned":true,"cpu_resize":true,"memory_resize":false,"secrets_update":false},"control_protocols":["json","cbor"]}
"#,
                )
                .await
                .unwrap();

            let (mut framed, _) = listener.accept().await.unwrap();
            let hello = codec::read_raw_frame(&mut framed).await.unwrap();
            let hello = Envelope::decode(&hello.body).unwrap().payload().unwrap();
            let welcome = ControlWelcome::negotiate(&hello, 64).unwrap();
            codec::write_raw_frame(
                &mut framed,
                &Envelope::new(1, "control.welcome", &welcome)
                    .unwrap()
                    .frame(0, 1)
                    .unwrap(),
            )
            .await
            .unwrap();
            if welcome.generation >= 4 {
                let cap_frame = codec::read_raw_frame(&mut framed).await.unwrap();
                let cap_request = Envelope::decode(&cap_frame.body).unwrap();
                assert_eq!(cap_request.t, "control.capabilities");
                let runtime_caps = microsandbox_protocol::control::RuntimeCapabilities {
                    disk_compact_owned: true,
                    cpu_resize: true,
                    ..Default::default()
                };
                codec::write_raw_frame(
                    &mut framed,
                    &Envelope::new(2, "control.capabilities.result", &runtime_caps)
                        .unwrap()
                        .frame(cap_frame.id, 1)
                        .unwrap(),
                )
                .await
                .unwrap();
            }

            let compact_frame = codec::read_raw_frame(&mut framed).await.unwrap();
            let compact_request = Envelope::decode(&compact_frame.body).unwrap();
            assert_eq!(compact_request.t, "control.disk.compact");
            tokio::time::pause();
            tokio::time::sleep(DEFAULT_REQUEST_TIMEOUT + Duration::from_secs(60)).await;
            tokio::time::resume();
            let reply = DiskCompactionResult {
                total_us: 42,
                ..Default::default()
            };
            codec::write_raw_frame(
                &mut framed,
                &Envelope::new(2, "control.disk.compact.result", &reply)
                    .unwrap()
                    .frame(compact_frame.id, 1)
                    .unwrap(),
            )
            .await
            .unwrap();

            let cpu_frame = codec::read_raw_frame(&mut framed).await.unwrap();
            let cpu_request = Envelope::decode(&cpu_frame.body).unwrap();
            assert_eq!(cpu_request.t, "control.cpu.state");
            tokio::time::pause();
            std::future::pending::<()>().await;
        });

        let session = backend
            .require_control_session("compact-timeout")
            .await
            .unwrap();
        assert_eq!(session.mode(), ControlMode::Framed);

        let result = session
            .compact_disks(DiskCompactionTarget::All, None, false)
            .await
            .unwrap();
        assert_eq!(result.total_us, 42);

        let ordinary_started = Instant::now();
        let error = session.request(&GetCpuState).await.unwrap_err();
        let ordinary_elapsed = ordinary_started.elapsed();
        tokio::time::resume();
        server.abort();
        let _ = server.await;

        assert!(
            matches!(
                error.as_ref(),
                ControlClientError::Client(client)
                    if client.kind == ErrorKind::Timeout && client.delivery == Delivery::Unknown
            ),
            "expected Timeout/Unknown for ordinary RPC, got {error:?}"
        );
        assert!(
            ordinary_elapsed >= DEFAULT_REQUEST_TIMEOUT
                && ordinary_elapsed < DEFAULT_REQUEST_TIMEOUT + Duration::from_secs(5),
            "ordinary RPC should keep DEFAULT_REQUEST_TIMEOUT, elapsed {ordinary_elapsed:?}"
        );
    }

    #[tokio::test]
    async fn compact_disks_outlasts_default_request_timeout_over_legacy_json() {
        use microsandbox_types::{DiskCompactionResult, DiskCompactionTarget};

        let (_root, backend, listener) = seed_compaction_endpoint(true).await;
        let server = tokio::spawn(async move {
            for request_index in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                let response = if request_index == 0 {
                    assert_eq!(request["op"], "capabilities");
                    serde_json::json!({
                        "ok": true,
                        "capabilities": {
                            "disk_compact_owned": true,
                            "cpu_resize": false,
                            "memory_resize": false,
                            "secrets_update": false
                        }
                    })
                } else {
                    assert_eq!(request["op"], "disk_compact");
                    tokio::time::pause();
                    tokio::time::sleep(DEFAULT_REQUEST_TIMEOUT + Duration::from_secs(60)).await;
                    tokio::time::resume();
                    serde_json::json!({
                        "ok": true,
                        "compaction": DiskCompactionResult {
                            total_us: 77,
                            ..Default::default()
                        }
                    })
                };
                stream
                    .get_mut()
                    .write_all(format!("{response}\n").as_bytes())
                    .await
                    .unwrap();
            }
        });

        let session = backend
            .require_control_session("compact-timeout")
            .await
            .unwrap();
        assert_eq!(session.mode(), ControlMode::Json);

        let result = session
            .compact_disks(DiskCompactionTarget::Root, Some(3), false)
            .await
            .unwrap();
        assert_eq!(result.total_us, 77);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn compact_disks_times_out_at_dedicated_compaction_deadline_without_retry() {
        use microsandbox_types::DiskCompactionTarget;

        let (_root, backend, listener) = seed_compaction_endpoint(false).await;
        let attempts = Arc::new(AtomicUsize::new(0));
        let server_attempts = attempts.clone();
        let server = tokio::spawn(async move {
            let (caps_stream, _) = listener.accept().await.unwrap();
            let mut caps_stream = BufReader::new(caps_stream);
            let mut line = String::new();
            caps_stream.read_line(&mut line).await.unwrap();
            caps_stream
                .get_mut()
                .write_all(
                    br#"{"ok":true,"capabilities":{"disk_compact_owned":true,"cpu_resize":false,"memory_resize":false,"secrets_update":false},"control_protocols":["json","cbor"]}
"#,
                )
                .await
                .unwrap();

            let (mut framed, _) = listener.accept().await.unwrap();
            let hello = codec::read_raw_frame(&mut framed).await.unwrap();
            let hello = Envelope::decode(&hello.body).unwrap().payload().unwrap();
            let welcome = ControlWelcome::negotiate(&hello, 64).unwrap();
            codec::write_raw_frame(
                &mut framed,
                &Envelope::new(1, "control.welcome", &welcome)
                    .unwrap()
                    .frame(0, 1)
                    .unwrap(),
            )
            .await
            .unwrap();
            if welcome.generation >= 4 {
                let cap_frame = codec::read_raw_frame(&mut framed).await.unwrap();
                let cap_request = Envelope::decode(&cap_frame.body).unwrap();
                assert_eq!(cap_request.t, "control.capabilities");
                let runtime_caps = microsandbox_protocol::control::RuntimeCapabilities {
                    disk_compact_owned: true,
                    ..Default::default()
                };
                codec::write_raw_frame(
                    &mut framed,
                    &Envelope::new(2, "control.capabilities.result", &runtime_caps)
                        .unwrap()
                        .frame(cap_frame.id, 1)
                        .unwrap(),
                )
                .await
                .unwrap();
            }

            let compact_frame = codec::read_raw_frame(&mut framed).await.unwrap();
            let compact_request = Envelope::decode(&compact_frame.body).unwrap();
            assert_eq!(compact_request.t, "control.disk.compact");
            server_attempts.fetch_add(1, Ordering::SeqCst);
            tokio::time::pause();
            std::future::pending::<()>().await;
        });

        let session = backend
            .require_control_session("compact-timeout")
            .await
            .unwrap();
        let started = Instant::now();
        let error = session
            .compact_disks(DiskCompactionTarget::All, None, false)
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        tokio::time::resume();
        server.abort();
        let _ = server.await;

        assert!(
            matches!(
                &error,
                crate::MicrosandboxError::ControlClient(client)
                    if matches!(
                        client.as_ref(),
                        ControlClientError::Client(inner)
                            if inner.kind == ErrorKind::Timeout && inner.delivery == Delivery::Unknown
                    )
            ),
            "expected Timeout/Unknown after compaction deadline, got {error:?}"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(
            elapsed >= LIVE_DISK_COMPACT_REQUEST_TIMEOUT
                && elapsed < LIVE_DISK_COMPACT_REQUEST_TIMEOUT + Duration::from_secs(5),
            "compaction should wait for its dedicated deadline, elapsed {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn compact_disks_dry_run_keeps_default_request_timeout() {
        use microsandbox_types::DiskCompactionTarget;

        let (_root, backend, listener) = seed_compaction_endpoint(false).await;
        let server = tokio::spawn(async move {
            let (caps_stream, _) = listener.accept().await.unwrap();
            let mut caps_stream = BufReader::new(caps_stream);
            let mut line = String::new();
            caps_stream.read_line(&mut line).await.unwrap();
            caps_stream
                .get_mut()
                .write_all(
                    br#"{"ok":true,"capabilities":{"disk_compact_owned":true,"cpu_resize":false,"memory_resize":false,"secrets_update":false},"control_protocols":["json","cbor"]}
"#,
                )
                .await
                .unwrap();

            let (mut framed, _) = listener.accept().await.unwrap();
            let hello = codec::read_raw_frame(&mut framed).await.unwrap();
            let hello = Envelope::decode(&hello.body).unwrap().payload().unwrap();
            let welcome = ControlWelcome::negotiate(&hello, 64).unwrap();
            codec::write_raw_frame(
                &mut framed,
                &Envelope::new(1, "control.welcome", &welcome)
                    .unwrap()
                    .frame(0, 1)
                    .unwrap(),
            )
            .await
            .unwrap();
            if welcome.generation >= 4 {
                let cap_frame = codec::read_raw_frame(&mut framed).await.unwrap();
                let cap_request = Envelope::decode(&cap_frame.body).unwrap();
                assert_eq!(cap_request.t, "control.capabilities");
                let runtime_caps = microsandbox_protocol::control::RuntimeCapabilities {
                    disk_compact_owned: true,
                    ..Default::default()
                };
                codec::write_raw_frame(
                    &mut framed,
                    &Envelope::new(2, "control.capabilities.result", &runtime_caps)
                        .unwrap()
                        .frame(cap_frame.id, 1)
                        .unwrap(),
                )
                .await
                .unwrap();
            }

            let compact_frame = codec::read_raw_frame(&mut framed).await.unwrap();
            let compact_request = Envelope::decode(&compact_frame.body).unwrap();
            assert_eq!(compact_request.t, "control.disk.compact");
            let payload: microsandbox_protocol::control::DiskCompact =
                compact_request.payload().unwrap();
            assert!(payload.dry_run);
            tokio::time::pause();
            std::future::pending::<()>().await;
        });

        let session = backend
            .require_control_session("compact-timeout")
            .await
            .unwrap();
        let started = Instant::now();
        let error = session
            .compact_disks(DiskCompactionTarget::All, None, true)
            .await
            .unwrap_err();
        let elapsed = started.elapsed();
        tokio::time::resume();
        server.abort();
        let _ = server.await;

        assert!(
            matches!(
                &error,
                crate::MicrosandboxError::ControlClient(client)
                    if matches!(
                        client.as_ref(),
                        ControlClientError::Client(inner)
                            if inner.kind == ErrorKind::Timeout && inner.delivery == Delivery::Unknown
                    )
            ),
            "expected Timeout/Unknown for dry-run compaction, got {error:?}"
        );
        assert!(
            elapsed >= DEFAULT_REQUEST_TIMEOUT
                && elapsed < DEFAULT_REQUEST_TIMEOUT + Duration::from_secs(5),
            "dry-run compaction should keep DEFAULT_REQUEST_TIMEOUT, elapsed {elapsed:?}"
        );
    }
}
