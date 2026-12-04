//! Exercise the actual connection loop over local IPC, with deterministic read/flush barriers.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use futures::task::AtomicWaker;
use microsandbox::context::LocalContext;
use microsandbox_protocol::supervisor::{
    ClientInstanceId, DurableMutation, MutationSubmission, SandboxCreateOptions, SandboxLineageId,
    SupervisorStatus, VersionedDocument,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Notify, mpsc},
    task::JoinHandle,
    time::{advance, pause, timeout},
};

use super::*;

#[cfg(unix)]
use tokio::net::UnixStream as ClientStream;
#[cfg(unix)]
use tokio::net::UnixStream as ServerStream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient as ClientStream, NamedPipeServer as ServerStream, ServerOptions,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Default)]
struct FlushGate {
    held: AtomicBool,
    fail: AtomicBool,
    waker: AtomicWaker,
    blocked: Notify,
}

/// Observe consumption, not just client writes: the kernel accepting a prefix does not prove
/// that the parser consumed it. The flush gate keeps another request alive until that point.
struct ObservedStream {
    stream: ServerStream,
    consumed: usize,
    pending: mpsc::UnboundedSender<usize>,
    flush: Arc<FlushGate>,
}

struct Peer {
    client: Option<ClientStream>,
    server: Arc<SupervisorServer>,
    connection: JoinHandle<SupervisorServiceResult<()>>,
    pending: mpsc::UnboundedReceiver<usize>,
    flush: Arc<FlushGate>,
    sent: usize,
    _home: TempDir,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl FlushGate {
    fn hold(&self) {
        self.held.store(true, Ordering::SeqCst);
    }

    fn release(&self) {
        self.held.store(false, Ordering::SeqCst);
        self.waker.wake();
    }
}

impl Peer {
    async fn new(max_in_flight: u32, max_watches: u32) -> Self {
        let home = crate::test_home::private_home();
        // Match the protected production home contract regardless of the test
        // runner's umask; never relax catalog admission for an IPC fixture.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let backend = LocalContext::builder().home(home.path()).build().unwrap();
        let server = Arc::new(
            SupervisorServer::from_backend(Arc::new(backend), LaunchProfile::Explicit)
                .await
                .unwrap(),
        );
        let (client, stream) = transport_pair().await;
        let (pending_tx, pending) = mpsc::unbounded_channel();
        let flush = Arc::new(FlushGate::default());
        let transport = ObservedStream {
            stream,
            consumed: 0,
            pending: pending_tx,
            flush: flush.clone(),
        };
        let connection_server = server.clone();
        let connection =
            tokio::spawn(async move { connection_server.serve_stream(transport).await });
        let mut peer = Self {
            client: Some(client),
            server,
            connection,
            pending,
            flush,
            sent: 0,
            _home: home,
        };
        let hello = SupervisorHello {
            protocol: SUPERVISOR_PROTOCOL.into(),
            min_generation: MIN_SUPERVISOR_GENERATION,
            max_generation: SUPERVISOR_GENERATION,
            implementation_version: "frame-regression-test".into(),
            client_instance_id: ClientInstanceId([1; 16]),
            canonical_home_digest: peer.server.home_digest,
            requested_limits: SupervisorLimits {
                max_frame_size: MAX_SUPERVISOR_FRAME_SIZE,
                max_in_flight,
                max_watches,
            },
            resume_catalog_revision: None,
        };
        peer.send(SUPERVISOR_MAGIC).await;
        peer.send(&frame_bytes(0, "supervisor.hello", &hello).await)
            .await;
        let (_, welcome) = peer.response().await;
        assert_eq!(welcome.t, "supervisor.welcome");
        let welcome: SupervisorWelcome = welcome.payload().unwrap();
        assert_eq!(welcome.effective_limits.max_in_flight, max_in_flight);
        assert_eq!(welcome.effective_limits.max_watches, max_watches);
        peer.await_read_pending().await;
        peer
    }

    async fn send(&mut self, bytes: &[u8]) {
        self.client
            .as_mut()
            .unwrap()
            .write_all(bytes)
            .await
            .unwrap();
        self.sent += bytes.len();
    }

    async fn response(&mut self) -> (RawFrame, Envelope) {
        let frame = timeout(
            Duration::from_secs(2),
            codec::read_raw_frame(self.client.as_mut().unwrap()),
        )
        .await
        .expect("response deadline")
        .expect("valid response frame");
        let envelope = Envelope::decode(&frame.body).unwrap();
        (frame, envelope)
    }

    async fn await_read_pending(&mut self) {
        let sent = self.sent;
        timeout(Duration::from_secs(2), async {
            loop {
                let consumed = self
                    .pending
                    .recv()
                    .await
                    .expect("connection closed before read barrier");
                if consumed == sent {
                    break;
                }
                assert!(
                    consumed < sent,
                    "reader consumed bytes the test did not send"
                );
            }
        })
        .await
        .expect("parser never consumed the prefix");
        while self.pending.try_recv().is_ok() {}
    }

    async fn release_response(&mut self) {
        self.flush.release();
        // No further input is sent. Re-polling this pending socket read is driven by the
        // completed request waking the connection's JoinSet branch, the original failure.
        self.await_read_pending().await;
        assert_eq!(
            self.server.aggregate_requests.available_permits(),
            MAX_AGGREGATE_REQUESTS
        );
    }

    async fn assert_reclaimed(&self) {
        timeout(Duration::from_secs(2), async {
            loop {
                if self.server.aggregate_requests.available_permits() == MAX_AGGREGATE_REQUESTS
                    && self.server.aggregate_watches.available_permits() == MAX_AGGREGATE_WATCHES
                    && self.server.queued_response_bytes.available_permits()
                        == MAX_AGGREGATE_QUEUED_RESPONSE_BYTES
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("connection leaked admission or response permits");
    }

    async fn finish(mut self) {
        // Named pipes have no write-half shutdown. Closing the client works on both platforms.
        drop(self.client.take());
        timeout(Duration::from_secs(2), &mut self.connection)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        self.assert_reclaimed().await;
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl AsyncRead for ObservedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.consumed += buf.filled().len() - before;
        if result.is_pending() {
            let _ = self.pending.send(self.consumed);
        }
        result
    }
}

impl AsyncWrite for ObservedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush.waker.register(cx.waker());
        if self.flush.held.load(Ordering::SeqCst) {
            self.flush.blocked.notify_one();
            return Poll::Pending;
        }
        if self.flush.fail.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected response failure",
            )));
        }
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        // A failed assertion must not leave the connection task running in the test runtime.
        self.connection.abort();
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
async fn transport_pair() -> (ClientStream, ServerStream) {
    ClientStream::pair().unwrap()
}

#[cfg(windows)]
async fn transport_pair() -> (ClientStream, ServerStream) {
    let name = format!(
        r"\\.\pipe\msb-frame-test-{}",
        hex::encode(crate::new_supervisor_request_id().0)
    );
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .unwrap();
    let client = ClientOptions::new().open(&name).unwrap();
    server.connect().await.unwrap();
    (client, server)
}

async fn frame_bytes(id: u32, kind: &str, payload: &impl Serialize) -> Vec<u8> {
    let frame = Envelope::new(SUPERVISOR_GENERATION, kind, payload)
        .unwrap()
        .frame(id, 0)
        .unwrap();
    let mut bytes = Vec::new();
    codec::write_raw_frame(&mut bytes, &frame).await.unwrap();
    bytes
}

async fn watch(peer: &mut Peer, id: u32) {
    let request = WatchCatalog {
        after_revision: 0,
        sandbox_lineage_ids: Vec::new(),
        operation_ids: Vec::new(),
        event_families: Vec::new(),
    };
    peer.send(&frame_bytes(id, "supervisor.watch", &request).await)
        .await;
    let (frame, event) = peer.response().await;
    assert_eq!(frame.id, id);
    assert_eq!(frame.flags, 0);
    assert_eq!(event.t, "supervisor.event");
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn unsupported_confinement_is_rejected_over_ipc_without_admitting_work() {
    let mut peer = Peer::new(4, 2).await;
    for profile in ["linux-jail-v1", "linux-v1", "unknown", "NONE", "none "] {
        let submission = MutationSubmission {
            durable: DurableMutation {
                mutation: Mutation {
                    supervisor_request_id: crate::new_supervisor_request_id(),
                    expected_catalog_revision: None,
                    intent: CreateSandboxIntent {
                        sandbox_lineage_id: SandboxLineageId([19; 16]),
                        name: "must-not-launch".into(),
                        spec: VersionedDocument {
                            schema_generation: 1,
                            cbor: vec![0xa0],
                        },
                        create_options: SandboxCreateOptions::default(),
                        isolation_profile: profile.into(),
                    },
                },
                input_requirements: Vec::new(),
            },
            transient_inputs: None,
        };
        // Replay the exact refusal too: neither path may reserve or enqueue anything.
        for _ in 0..2 {
            peer.send(&frame_bytes(1, "sandbox.create", &submission).await)
                .await;
            let (frame, envelope) = peer.response().await;
            assert_eq!(frame.flags, FLAG_TERMINAL);
            let error: SupervisorError = envelope.payload().unwrap();
            assert_eq!(error.code, "unsupported_isolation_profile");
            peer.await_read_pending().await;
        }
    }
    let status = peer.server.status().await.unwrap();
    assert_eq!(status.sandbox_count, 0);
    assert_eq!(status.obligations.non_terminal_operations, 0);
    assert!(
        peer.server
            .store
            .claim_next_operation()
            .await
            .unwrap()
            .is_none()
    );
    peer.finish().await;
}

#[tokio::test]
async fn heartbeat_does_not_skip_events_committed_after_its_scan() {
    let mut peer = Peer::new(4, 2).await;
    // The initial scan runs before the boundary is emitted. Hold that boundary's flush so
    // another commit deterministically lands between the scan and the heartbeat.
    peer.flush.hold();
    watch(&mut peer, 1).await;
    peer.flush.blocked.notified().await;
    let accepted = peer
        .server
        .store
        .accept_create(&DurableMutation {
            mutation: Mutation {
                supervisor_request_id: crate::new_supervisor_request_id(),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: SandboxLineageId([17; 16]),
                    name: "after-scan".into(),
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: vec![0xa0],
                    },
                    create_options: SandboxCreateOptions::default(),
                    isolation_profile: "none".into(),
                },
            },
            input_requirements: Vec::new(),
        })
        .await
        .unwrap();
    tokio::time::sleep(WATCH_HEARTBEAT_INTERVAL + Duration::from_millis(20)).await;
    peer.flush.release();

    let (_, heartbeat) = peer.response().await;
    let heartbeat: CatalogEvent = heartbeat.payload().unwrap();
    assert_eq!(heartbeat.event_kind, "supervisor.heartbeat");
    assert_eq!(
        heartbeat.catalog_revision, 0,
        "unscanned commit is not resumable"
    );
    let (_, event) = peer.response().await;
    let event: CatalogEvent = event.payload().unwrap();
    assert_eq!(event.event_kind, "sandbox.create.accepted");
    assert_eq!(event.catalog_revision, accepted.operation.catalog_revision);
    peer.finish().await;
}

#[tokio::test]
async fn fragmented_frames_survive_completion_at_every_byte_boundary() {
    let mut peer = Peer::new(4, 2).await;
    let bytes = frame_bytes(2, "supervisor.status", &Empty {}).await;
    // This includes every split in the length, correlation ID, flags, envelope, and payload.
    for split in 1..bytes.len() {
        peer.flush.hold();
        peer.send(&frame_bytes(1, "supervisor.capabilities", &Empty {}).await)
            .await;
        let (first, _) = peer.response().await;
        assert_eq!(first.id, 1);
        peer.flush.blocked.notified().await;
        peer.send(&bytes[..split]).await;
        peer.await_read_pending().await;
        peer.release_response().await;
        peer.send(&bytes[split..]).await;
        let (second, envelope) = peer.response().await;
        assert_eq!(second.id, 2, "split {split}");
        assert_eq!(second.flags, FLAG_TERMINAL);
        assert_eq!(envelope.t, "supervisor.status.result");
        let status: SupervisorStatus = envelope.payload().unwrap();
        assert_eq!(status.launch_profile, LaunchProfile::Explicit);
        peer.await_read_pending().await;
    }
    peer.finish().await;
}

#[tokio::test]
async fn partial_frame_deadline_survives_completions_and_trickling_bytes() {
    let mut peer = Peer::new(8, 2).await;
    peer.flush.hold();
    for id in 1..=4 {
        peer.send(&frame_bytes(id, "supervisor.capabilities", &Empty {}).await)
            .await;
    }
    peer.response().await;
    peer.flush.blocked.notified().await;
    let bytes = frame_bytes(9, "supervisor.status", &Empty {}).await;
    peer.send(&bytes[..1]).await;
    peer.await_read_pending().await;
    pause();
    advance(Duration::from_secs(2)).await;
    peer.flush.release();
    for _ in 0..3 {
        peer.response().await;
    }
    peer.await_read_pending().await;
    peer.send(&bytes[1..3]).await;
    peer.await_read_pending().await;
    advance(DEFAULT_SUPERVISOR_SETUP_TIMEOUT - Duration::from_secs(2)).await;
    // A restarted deadline would still have two seconds left here.
    let result = timeout(Duration::from_millis(100), &mut peer.connection)
        .await
        .expect("partial-frame deadline was reset")
        .unwrap();
    assert!(
        matches!(result, Err(SupervisorServiceError::Io(ref e)) if e.kind() == io::ErrorKind::TimedOut)
    );
    peer.assert_reclaimed().await;
}

#[tokio::test]
async fn idle_connection_survives_partial_frame_timeout_interval() {
    let mut peer = Peer::new(4, 2).await;
    pause();
    advance(DEFAULT_SUPERVISOR_SETUP_TIMEOUT * 2).await;
    assert!(!peer.connection.is_finished());
    peer.send(&frame_bytes(1, "supervisor.capabilities", &Empty {}).await)
        .await;
    assert_eq!(peer.response().await.0.id, 1);
    peer.finish().await;
}

#[tokio::test]
async fn partial_frame_eof_reclaims_active_watch() {
    let mut peer = Peer::new(4, 2).await;
    watch(&mut peer, 1).await;
    peer.send(&[0, 0]).await;
    peer.await_read_pending().await;
    drop(peer.client.take());
    let result = timeout(Duration::from_secs(2), &mut peer.connection)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(result, Err(SupervisorServiceError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof)
    );
    peer.assert_reclaimed().await;
}

#[tokio::test]
async fn shutdown_during_partial_frame_drains_watch_and_reclaims_permits() {
    let mut peer = Peer::new(4, 2).await;
    watch(&mut peer, 1).await;
    peer.send(&[0, 0]).await;
    peer.await_read_pending().await;
    peer.server.shutdown.send(true).unwrap();
    timeout(Duration::from_secs(2), &mut peer.connection)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (terminal, _) = peer.response().await;
    assert_eq!(terminal.id, 1);
    assert_eq!(terminal.flags, FLAG_TERMINAL);
    peer.assert_reclaimed().await;
}

#[tokio::test]
async fn response_failure_during_partial_frame_aborts_connection() {
    let mut peer = Peer::new(4, 2).await;
    watch(&mut peer, 1).await;
    peer.flush.hold();
    peer.send(&frame_bytes(2, "supervisor.capabilities", &Empty {}).await)
        .await;
    peer.response().await;
    peer.flush.blocked.notified().await;
    peer.send(&[0, 0]).await;
    peer.await_read_pending().await;
    peer.flush.fail.store(true, Ordering::SeqCst);
    peer.flush.release();
    timeout(Duration::from_secs(2), &mut peer.connection)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    peer.assert_reclaimed().await;
}

#[tokio::test]
async fn independent_unary_requests_finish_out_of_order() {
    let mut peer = Peer::new(4, 2).await;
    let server = peer.server.clone();
    let admission = server.mutation_gate.write().await;
    // The first unary blocks at admission. Its intentionally invalid payload ensures that
    // releasing the gate cannot perform a lifecycle mutation or require a guest runtime.
    peer.send(&frame_bytes(1, "sandbox.touch", &Empty {}).await)
        .await;
    peer.await_read_pending().await;
    peer.send(&frame_bytes(2, "supervisor.capabilities", &Empty {}).await)
        .await;
    let (second, envelope) = peer.response().await;
    assert_eq!(second.id, 2);
    assert_eq!(second.flags, FLAG_TERMINAL);
    assert_eq!(envelope.t, "supervisor.capabilities.result");
    drop(admission);
    let (first, envelope) = peer.response().await;
    assert_eq!(first.id, 1);
    assert_eq!(first.flags, FLAG_TERMINAL);
    let error: SupervisorError = envelope.payload().unwrap();
    assert_eq!(error.code, "invalid_payload");
    peer.finish().await;
}

#[tokio::test]
async fn watches_do_not_serialize_unary_requests_and_limits_still_apply() {
    let mut peer = Peer::new(2, 1).await;
    watch(&mut peer, 1).await;
    let request = WatchCatalog {
        after_revision: 0,
        sandbox_lineage_ids: Vec::new(),
        operation_ids: Vec::new(),
        event_families: Vec::new(),
    };
    peer.send(&frame_bytes(2, "supervisor.watch", &request).await)
        .await;
    let (frame, envelope) = peer.response().await;
    assert_eq!(frame.id, 2);
    let error: SupervisorError = envelope.payload().unwrap();
    assert_eq!(error.code, "capacity");
    peer.send(&frame_bytes(3, "supervisor.capabilities", &Empty {}).await)
        .await;
    let (frame, envelope) = peer.response().await;
    assert_eq!(frame.id, 3);
    assert_eq!(frame.flags, FLAG_TERMINAL);
    assert_eq!(envelope.t, "supervisor.capabilities.result");
    // Request 3 finishes while the earlier watch remains active.
    assert_eq!(
        peer.server.aggregate_watches.available_permits(),
        MAX_AGGREGATE_WATCHES - 1
    );
    peer.finish().await;

    let mut peer = Peer::new(2, 2).await;
    watch(&mut peer, 1).await;
    watch(&mut peer, 2).await;
    peer.send(&frame_bytes(3, "supervisor.capabilities", &Empty {}).await)
        .await;
    let (frame, envelope) = peer.response().await;
    assert_eq!(frame.id, 3);
    let error: SupervisorError = envelope.payload().unwrap();
    assert_eq!(error.code, "capacity");
    peer.finish().await;
}
