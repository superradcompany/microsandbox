//! Integration tests for cloud agent dialing, connection reuse, and readiness caching.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use futures::StreamExt;
use microsandbox_protocol::{
    bulk::{
        BULK_FLOW_MASK_GUEST_TO_HOST, BulkAccepted, BulkFinish, BulkFlow, BulkKind, BulkRecord,
        DEFAULT_BULK_WINDOW, DEFAULT_FILESYSTEM_BULK_WINDOW, MAX_BULK_WINDOW,
    },
    codec,
    core::Ready,
    exec::{ExecExited, ExecRequest, ExecSignal, ExecStarted, ExecStdout},
    fs::{
        FsData, FsOp, FsReadFileRequest, FsRequest, FsResponse, FsResponseData, FsWriteFileRequest,
    },
    message::{Message, MessageType, PROTOCOL_VERSION},
};
use microsandbox_types::CloudCreateSandboxResponse;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, broadcast, mpsc},
};
use tokio_tungstenite::tungstenite::handshake::server::Request;

use super::{RemoteContext, ws_io::WsByteStream};
use crate::{
    MicrosandboxError,
    context::{Context, SandboxRemoteState},
    sandbox::{Sandbox, SandboxConfig, exec::ExecEvent},
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Fake cloud control-plane + WebSocket agent gateway for integration tests.
struct FakeGateway {
    url: String,
    upgrades: Arc<AtomicUsize>,
    ticketed_upgrades: Arc<AtomicUsize>,
    control_requests: Arc<AtomicUsize>,
    fs_ops: Arc<std::sync::Mutex<Vec<&'static str>>>,
    fs_read_bulk_windows: Arc<std::sync::Mutex<Vec<u64>>>,
    stopped: Arc<AtomicBool>,
    delay: Arc<LaunchDelay>,
    /// Signals active guest connections to disconnect (simulating an external stop).
    disconnect_tx: broadcast::Sender<()>,
    closes: mpsc::UnboundedReceiver<()>,
    signals: mpsc::UnboundedReceiver<(u32, i32)>,
}

/// Hold one launch response until a later lifecycle request has completed.
#[derive(Default)]
struct LaunchDelay {
    armed: AtomicBool,
    pending: Notify,
    release: Notify,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl FakeGateway {
    async fn start() -> Self {
        Self::start_with(Ready::default()).await
    }

    async fn start_with(hello: Ready) -> Self {
        Self::start_with_version(hello, None).await
    }

    async fn start_with_version(hello: Ready, version: Option<u8>) -> Self {
        Self::start_with_options(hello, version, false).await
    }

    async fn start_with_options(hello: Ready, version: Option<u8>, restart_ticket: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let upgrades = Arc::new(AtomicUsize::new(0));
        let control_requests = Arc::new(AtomicUsize::new(0));
        let fs_ops = Arc::new(std::sync::Mutex::new(Vec::new()));
        let fs_read_bulk_windows = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let (disconnect_tx, _) = broadcast::channel(8);
        let (close_tx, closes) = mpsc::unbounded_channel();
        let (signal_tx, signals) = mpsc::unbounded_channel();

        let ticketed_upgrades = Arc::new(AtomicUsize::new(0));
        let ticketed = Arc::clone(&ticketed_upgrades);
        let counted = Arc::clone(&upgrades);
        let control_counted = Arc::clone(&control_requests);
        let recorded_fs_ops = Arc::clone(&fs_ops);
        let recorded_fs_read_bulk_windows = Arc::clone(&fs_read_bulk_windows);
        let stopped_state = Arc::clone(&stopped);
        let delay = Arc::new(LaunchDelay::default());
        let launch_delay = Arc::clone(&delay);
        let disconnect = disconnect_tx.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let counted = Arc::clone(&counted);
                let ticketed = Arc::clone(&ticketed);
                let control_counted = Arc::clone(&control_counted);
                let recorded_fs_ops = Arc::clone(&recorded_fs_ops);
                let recorded_fs_read_bulk_windows = Arc::clone(&recorded_fs_read_bulk_windows);
                let stopped_state = Arc::clone(&stopped_state);
                let delay = Arc::clone(&launch_delay);
                let hello = hello.clone();
                let close_tx = close_tx.clone();
                let signal_tx = signal_tx.clone();
                let mut disconnect_rx = disconnect.subscribe();
                tokio::spawn(async move {
                    let mut peek = [0u8; 512];
                    let Ok(n) = stream.peek(&mut peek).await else {
                        return;
                    };
                    let request_line = std::str::from_utf8(&peek[..n])
                        .ok()
                        .and_then(|head| head.lines().next())
                        .unwrap_or_default();
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .split('?')
                        .next()
                        .unwrap_or_default();
                    if path.ends_with("/agent") {
                        if stopped_state.load(Ordering::SeqCst) {
                            let mut request = Vec::new();
                            while !request.ends_with(b"\r\n\r\n") {
                                let Ok(byte) = stream.read_u8().await else {
                                    return;
                                };
                                request.push(byte);
                                if request.len() >= 16_384 {
                                    return;
                                }
                            }
                            let body = serde_json::json!({
                                "error": {
                                    "code": "sandbox_not_running",
                                    "message": "sandbox is not running"
                                }
                            })
                            .to_string();
                            let response = format!(
                                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(response.as_bytes()).await;
                            return;
                        }
                        #[expect(
                            clippy::result_large_err,
                            reason = "tungstenite requires an HTTP error response by value"
                        )]
                        let capture = |request: &Request, response| {
                            assert_eq!(request.headers()["authorization"], "Bearer test-key");
                            if let Some(ticket) = request.headers().get("x-msb-agent-ticket") {
                                let expected = if restart_ticket {
                                    "agent_tok_restart"
                                } else {
                                    "agent_tok_test"
                                };
                                assert!(ticket == expected);
                                ticketed.fetch_add(1, Ordering::SeqCst);
                            }
                            Ok(response)
                        };
                        let Ok(socket) = tokio_tungstenite::accept_hdr_async(stream, capture).await
                        else {
                            return;
                        };
                        counted.fetch_add(1, Ordering::SeqCst);
                        tokio::select! {
                            () = play_guest(WsByteStream::new(socket), hello, version, signal_tx, recorded_fs_ops, recorded_fs_read_bulk_windows) => {}
                            _ = disconnect_rx.recv() => {}
                        }
                        let _ = close_tx.send(());
                    } else {
                        control_counted.fetch_add(1, Ordering::SeqCst);
                        serve_http_control(stream, &stopped_state, restart_ticket, &delay).await;
                    }
                });
            }
        });

        Self {
            url,
            upgrades,
            ticketed_upgrades,
            control_requests,
            fs_ops,
            fs_read_bulk_windows,
            stopped,
            delay,
            disconnect_tx,
            closes,
            signals,
        }
    }

    fn upgrades(&self) -> usize {
        self.upgrades.load(Ordering::SeqCst)
    }

    fn control_requests(&self) -> usize {
        self.control_requests.load(Ordering::SeqCst)
    }

    fn take_fs_ops(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.fs_ops.lock().unwrap())
    }

    fn take_fs_read_bulk_windows(&self) -> Vec<u64> {
        std::mem::take(&mut *self.fs_read_bulk_windows.lock().unwrap())
    }

    /// Simulate an external stop: mark stopped and close active agent WebSockets.
    async fn stop_externally(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        let _ = self.disconnect_tx.send(());
        self.expect_close().await;
        // Let the client transport task observe EOF before the next checkout.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    async fn expect_close(&mut self) {
        tokio::time::timeout(Duration::from_secs(2), self.closes.recv())
            .await
            .expect("the gateway sees a connection close")
            .unwrap();
    }

    async fn create_with_ticket(&self) -> Sandbox {
        let backend = crate::test_support::cloud_backend(self.url.clone(), "test-key").unwrap();
        backend
            .sandboxes()
            .builder("sandbox")
            .image("alpine")
            .create()
            .await
            .unwrap()
    }

    fn sandbox(&self) -> Sandbox {
        let backend = crate::test_support::cloud_backend(self.url.clone(), "test-key").unwrap();
        self.sandbox_on(backend)
    }

    fn sandbox_on(&self, backend: RemoteContext) -> Sandbox {
        Sandbox::from_cloud_state(
            Arc::new(backend),
            SandboxRemoteState {
                id: "sandbox-id".to_owned(),
                org_id: "test-org".to_owned(),
                created_at: chrono::Utc::now(),
            },
            "sandbox".to_owned(),
            SandboxConfig::default(),
        )
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn serve_http_control(
    mut stream: TcpStream,
    stopped: &AtomicBool,
    restart_ticket: bool,
    delay: &LaunchDelay,
) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let Ok(byte) = stream.read_u8().await else {
            return;
        };
        request.push(byte);
        if request.len() >= 16_384 {
            return;
        }
    }
    let header_text = String::from_utf8_lossy(&request);
    let mut content_length = 0usize;
    for line in header_text.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }
    if content_length > 0 {
        let mut body = vec![0u8; content_length];
        if stream.read_exact(&mut body).await.is_err() {
            return;
        }
    }
    let mut parts = header_text
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts
        .next()
        .unwrap_or_default()
        .split('?')
        .next()
        .unwrap_or_default();

    let body = if method == "DELETE" {
        stopped.store(true, Ordering::SeqCst);
        serde_json::json!({"message": "deleted"}).to_string()
    } else {
        if method == "POST" && path.ends_with("/stop") {
            stopped.store(true, Ordering::SeqCst);
        } else if method == "POST" && (path.ends_with("/restart") || path.ends_with("/start")) {
            stopped.store(false, Ordering::SeqCst);
        }
        let status = if stopped.load(Ordering::SeqCst) {
            "stopped"
        } else {
            "running"
        };
        serde_json::json!({
            "id": "sandbox-id",
            "org_id": "test-org",
            "name": "sandbox",
            "slug": "sandbox",
            "status": status,
            "ephemeral": false,
            "created_at": "2026-11-15T00:00:00Z"
        })
        .to_string()
    };
    let requested_ticket = method == "POST"
        && header_text
            .lines()
            .any(|line| line.eq_ignore_ascii_case("x-msb-request-agent-ticket: 1"));
    let ticket = if requested_ticket && delay.armed.swap(false, Ordering::SeqCst) {
        delay.pending.notify_one();
        delay.release.notified().await;
        "x-msb-agent-ticket: agent_tok_stale\r\n"
    } else if requested_ticket && restart_ticket && path.ends_with("/restart") {
        "x-msb-agent-ticket: agent_tok_restart\r\n"
    } else if requested_ticket
        && header_text
            .lines()
            .next()
            .unwrap()
            .contains("wait_for=running")
    {
        "x-msb-agent-ticket: agent_tok_test\r\n"
    } else {
        ""
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\n{ticket}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
}

async fn play_guest<S>(
    mut stream: S,
    hello: Ready,
    version: Option<u8>,
    signals: mpsc::UnboundedSender<(u32, i32)>,
    fs_ops: Arc<std::sync::Mutex<Vec<&'static str>>>,
    fs_read_bulk_windows: Arc<std::sync::Mutex<Vec<u64>>>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(&1u32.to_be_bytes()).await.unwrap();
    stream.write_all(&1024u32.to_be_bytes()).await.unwrap();
    let mut ready = Message::with_payload(MessageType::Ready, 0, &hello).unwrap();
    if let Some(version) = version {
        ready.v = version;
    } else if hello.exec_limits.is_none() {
        // Speak generation 6 (inline CBOR FsData) in this lightweight test guest.
        ready.v = 6;
    }
    codec::write_message(&mut stream, &ready).await.unwrap();

    while let Ok(message) = codec::read_message(&mut stream).await {
        let id = message.id;
        let replies = match message.t {
            MessageType::ExecRequest => {
                let request = message.payload::<ExecRequest>().unwrap();
                let started =
                    Message::with_payload(MessageType::ExecStarted, id, &ExecStarted { pid: 7 });
                let exited =
                    Message::with_payload(MessageType::ExecExited, id, &ExecExited { code: 0 });

                match request.cmd.as_str() {
                    "sleep" => vec![started],
                    "echo" => {
                        let line = ExecStdout {
                            data: b"hello\n".to_vec(),
                        };
                        let printed = Message::with_payload(MessageType::ExecStdout, id, &line);

                        vec![started, printed, exited]
                    }
                    _ => vec![started, exited],
                }
            }
            MessageType::ExecSignal => {
                let signal = message.payload::<ExecSignal>().unwrap().signal;
                let _ = signals.send((id, signal));

                vec![Message::with_payload(
                    MessageType::ExecExited,
                    id,
                    &ExecExited { code: 137 },
                )]
            }
            MessageType::FsRequest => {
                let request = message.payload::<FsRequest>().unwrap();
                match request.op {
                    FsOp::OpenFile { .. } => {
                        fs_ops.lock().unwrap().push("open_file");
                        let opened = FsResponse {
                            ok: true,
                            error: None,
                            data: Some(FsResponseData::Handle(1)),
                        };
                        vec![Message::with_payload(MessageType::FsResponse, id, &opened)]
                    }
                    FsOp::Read { .. } => {
                        fs_ops.lock().unwrap().push("read");
                        if let Some(offer) = request.bulk {
                            fs_read_bulk_windows
                                .lock()
                                .unwrap()
                                .push(offer.guest_to_host_credit_limit);
                            let accepted = BulkAccepted {
                                kind: BulkKind::Filesystem,
                                flows: BULK_FLOW_MASK_GUEST_TO_HOST,
                                format: offer.format,
                                max_record_payload: offer.max_record_payload,
                                host_to_guest_credit_limit: 0,
                                guest_to_host_credit_limit: offer.guest_to_host_credit_limit,
                            };
                            let accepted_msg =
                                Message::with_payload(MessageType::BulkAccepted, id, &accepted)
                                    .unwrap();
                            if codec::write_message(&mut stream, &accepted_msg)
                                .await
                                .is_err()
                            {
                                return;
                            }
                            let record = BulkRecord {
                                id,
                                kind: BulkKind::Filesystem,
                                flow: BulkFlow::GuestToHost,
                                offset: 0,
                                payload: Bytes::from_static(b"file-contents"),
                            };
                            let mut raw_buf = Vec::new();
                            codec::encode_bulk_to_buf(&record, &mut raw_buf).unwrap();
                            if stream.write_all(&raw_buf).await.is_err() {
                                return;
                            }
                            let finish = BulkFinish {
                                kind: BulkKind::Filesystem,
                                flow: BulkFlow::GuestToHost,
                                final_offset: b"file-contents".len() as u64,
                            };
                            let done = FsResponse {
                                ok: true,
                                error: None,
                                data: None,
                            };
                            vec![
                                Message::with_payload(MessageType::BulkFinish, id, &finish),
                                Message::with_payload(MessageType::FsResponse, id, &done),
                            ]
                        } else {
                            let chunk = FsData {
                                data: b"file-contents".to_vec(),
                            };
                            let done = FsResponse {
                                ok: true,
                                error: None,
                                data: None,
                            };
                            vec![
                                Message::with_payload(MessageType::FsData, id, &chunk),
                                Message::with_payload(MessageType::FsResponse, id, &done),
                            ]
                        }
                    }
                    FsOp::Write { .. } => {
                        fs_ops.lock().unwrap().push("write");
                        // Wait for empty FsData EOF frame before acknowledging.
                        Vec::new()
                    }
                    FsOp::CloseHandle { .. } => {
                        fs_ops.lock().unwrap().push("close_handle");
                        let done = FsResponse {
                            ok: true,
                            error: None,
                            data: None,
                        };
                        vec![Message::with_payload(MessageType::FsResponse, id, &done)]
                    }
                    _ => {
                        let done = FsResponse {
                            ok: true,
                            error: None,
                            data: None,
                        };
                        vec![Message::with_payload(MessageType::FsResponse, id, &done)]
                    }
                }
            }
            MessageType::FsReadFile => {
                let request = message.payload::<FsReadFileRequest>().unwrap();
                fs_ops.lock().unwrap().push("read_file");
                let resp = match request.path.as_str() {
                    "/work/large.bin" => FsResponse {
                        ok: true,
                        error: None,
                        data: Some(FsResponseData::TooLarge {
                            size: Some(999_999),
                        }),
                    },
                    "/work/missing.txt" => FsResponse {
                        ok: false,
                        error: Some("open: No such file or directory".into()),
                        data: None,
                    },
                    "/work/malformed.txt" => FsResponse {
                        ok: true,
                        error: None,
                        data: Some(FsResponseData::Handle(7)),
                    },
                    "/work/over-cap-reply.bin" => FsResponse {
                        ok: true,
                        error: None,
                        data: Some(FsResponseData::Data(vec![0xFF; 2048])),
                    },
                    _ => FsResponse {
                        ok: true,
                        error: None,
                        data: Some(FsResponseData::Data(b"inline-contents".to_vec())),
                    },
                };
                vec![Message::with_payload(MessageType::FsResponse, id, &resp)]
            }
            MessageType::FsWriteFile => {
                let request = message.payload::<FsWriteFileRequest>().unwrap();
                fs_ops.lock().unwrap().push("write_file");
                let done = match request.path.as_str() {
                    "/work/malformed-write.txt" => FsResponse {
                        ok: true,
                        error: None,
                        data: Some(FsResponseData::Handle(9)),
                    },
                    _ => FsResponse {
                        ok: true,
                        error: None,
                        data: None,
                    },
                };
                vec![Message::with_payload(MessageType::FsResponse, id, &done)]
            }
            MessageType::FsData => {
                let chunk = message.payload::<FsData>().unwrap();
                if chunk.data.is_empty() {
                    let done = FsResponse {
                        ok: true,
                        error: None,
                        data: None,
                    };
                    vec![Message::with_payload(MessageType::FsResponse, id, &done)]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        };

        for reply in replies {
            if codec::write_message(&mut stream, &reply.unwrap())
                .await
                .is_err()
            {
                return;
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn create_and_start_supply_one_ticket_across_bound_clones() {
    let gateway = FakeGateway::start().await;
    let sandbox = gateway.create_with_ticket().await;
    assert_eq!(gateway.control_requests(), 1);

    let dial = |context: Arc<dyn Context>| async move {
        context
            .dial_agent("sandbox", Duration::from_secs(3))
            .await
            .unwrap()
    };
    // Rebinding the same name to a different ID must not transfer or consume the ticket.
    let replacement = sandbox
        .backend()
        .with_agent_identity("sandbox", "new-id")
        .unwrap();
    let _replacement = dial(replacement).await;
    assert_eq!(gateway.ticketed_upgrades.load(Ordering::SeqCst), 0);
    let _first = dial(sandbox.backend().clone_shared()).await;
    assert_eq!(gateway.ticketed_upgrades.load(Ordering::SeqCst), 1);
    let _second = dial(sandbox.backend().clone()).await;
    assert_eq!(gateway.upgrades(), 3);
    assert_eq!(gateway.ticketed_upgrades.load(Ordering::SeqCst), 1);

    sandbox.stop().await.unwrap();
    sandbox.ensure_running().await.unwrap();
    let _restarted = dial(sandbox.backend().clone()).await;
    assert_eq!(gateway.ticketed_upgrades.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn restart_before_first_dial_uses_only_the_new_runs_ticket() {
    for restart_ticket in [false, true] {
        let gateway = FakeGateway::start_with_options(Ready::default(), None, restart_ticket).await;
        let sandbox = gateway.create_with_ticket().await;

        let restarted = sandbox.restart().await.unwrap();
        let _client = restarted
            .backend()
            .dial_agent("sandbox", Duration::from_secs(3))
            .await
            .unwrap();

        assert_eq!(gateway.upgrades(), 1);
        assert_eq!(
            gateway.ticketed_upgrades.load(Ordering::SeqCst),
            usize::from(restart_ticket)
        );
    }
}

#[tokio::test]
async fn stop_before_first_dial_discards_the_unused_ticket() {
    for wait in [false, true] {
        let gateway = FakeGateway::start().await;
        let sandbox = gateway.create_with_ticket().await;
        let bound = sandbox.backend().clone_shared();

        if wait {
            sandbox.stop().await.unwrap();
        } else {
            sandbox.request_stop().await.unwrap();
        }
        // A different client starts the same sandbox without updating this handle.
        gateway.stopped.store(false, Ordering::SeqCst);
        let _client = bound
            .dial_agent("sandbox", Duration::from_secs(3))
            .await
            .unwrap();

        assert_eq!(gateway.upgrades(), 1);
        assert_eq!(gateway.ticketed_upgrades.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn late_start_or_restart_cannot_restore_a_ticket_after_stop() {
    for restart in [false, true] {
        let gateway = FakeGateway::start_with_options(Ready::default(), None, true).await;
        let sandbox = gateway.sandbox();
        gateway.stopped.store(!restart, Ordering::SeqCst);
        gateway.delay.armed.store(true, Ordering::SeqCst);

        let earlier = sandbox.clone();
        let launch = tokio::spawn(async move {
            if restart {
                earlier.restart().await.map(drop)
            } else {
                earlier.ensure_running().await
            }
        });
        tokio::time::timeout(Duration::from_secs(3), gateway.delay.pending.notified())
            .await
            .unwrap();
        sandbox.stop().await.unwrap();
        gateway.delay.release.notify_one();
        launch.await.unwrap().unwrap();

        // Simulate an independent start so we can inspect the next dial.
        gateway.stopped.store(false, Ordering::SeqCst);
        let _client = sandbox
            .backend()
            .dial_agent("sandbox", Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(gateway.ticketed_upgrades.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn late_restart_cannot_replace_the_newer_ticket() {
    let gateway = FakeGateway::start_with_options(Ready::default(), None, true).await;
    let sandbox = gateway.sandbox();
    gateway.delay.armed.store(true, Ordering::SeqCst);

    let earlier = sandbox.clone();
    let first = tokio::spawn(async move { earlier.restart().await });
    tokio::time::timeout(Duration::from_secs(3), gateway.delay.pending.notified())
        .await
        .unwrap();
    let newer = sandbox.restart().await.unwrap();
    gateway.delay.release.notify_one();
    let _older = first.await.unwrap().unwrap();

    // The gateway checks the exact restart ticket during the upgrade.
    let _client = newer
        .backend()
        .dial_agent("sandbox", Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(gateway.ticketed_upgrades.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn expired_agent_ticket_is_omitted_on_first_dial() {
    let gateway = FakeGateway::start().await;
    let sandbox = gateway.create_with_ticket().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::time::resume();

    let _client = sandbox
        .backend()
        .dial_agent("sandbox", Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(gateway.upgrades(), 1);
    assert_eq!(gateway.ticketed_upgrades.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn sequential_commands_reuse_one_websocket() {
    let gateway = FakeGateway::start().await;
    let sandbox = gateway.sandbox();

    for _ in 0..3 {
        let output = sandbox.exec("true", Vec::<String>::new()).await.unwrap();
        assert!(output.status().success);
    }

    assert_eq!(gateway.upgrades(), 1);
}

#[tokio::test]
async fn sequential_streaming_commands_reuse_one_websocket_without_dropping_handles() {
    let gateway = FakeGateway::start().await;
    let sandbox = gateway.sandbox();
    let mut retained = Vec::new();

    for _ in 0..3 {
        let mut handle = sandbox
            .exec_stream("true", Vec::<String>::new())
            .await
            .unwrap();
        let control = handle.control();
        let output = handle.collect().await.unwrap();
        assert!(output.status().success);
        // Keep handle and control alive across subsequent calls, matching
        // GC-managed bindings (Node/Bun/Python/Go) that retain wrappers.
        retained.push((handle, control));
    }

    assert_eq!(gateway.upgrades(), 1);
    drop(retained);
}

#[tokio::test]
async fn abandoned_command_closes_its_websocket_and_the_next_one_dials() {
    let mut gateway = FakeGateway::start().await;
    let sandbox = gateway.sandbox();
    let mut running = sandbox.exec_stream("sleep", ["1000"]).await.unwrap();
    assert!(matches!(
        running.recv().await,
        Some(ExecEvent::Started { .. })
    ));

    drop(running);
    gateway.expect_close().await;
    let next = sandbox.exec("true", Vec::<String>::new()).await.unwrap();

    // Closing was the kill: nothing travelled in-band.
    assert!(gateway.signals.try_recv().is_err());
    assert!(next.status().success);
    assert_eq!(gateway.upgrades(), 2);
}

#[tokio::test]
async fn commands_at_once_use_a_websocket_each() {
    let gateway = FakeGateway::start().await;
    let sandbox = gateway.sandbox();
    let mut running = sandbox.exec_stream("sleep", ["1000"]).await.unwrap();
    assert!(matches!(
        running.recv().await,
        Some(ExecEvent::Started { .. })
    ));

    let output = sandbox.exec("true", Vec::<String>::new()).await.unwrap();

    assert!(output.status().success);
    assert_eq!(gateway.upgrades(), 2);
}

#[tokio::test]
async fn file_requests_and_commands_take_turns_on_one_websocket() {
    let gateway = FakeGateway::start().await;
    let sandbox = gateway.sandbox();

    sandbox.fs().mkdir("/work").await.unwrap();
    sandbox
        .fs()
        .write("/work/app.py", b"print(1)")
        .await
        .unwrap();
    let output = sandbox.exec("true", Vec::<String>::new()).await.unwrap();
    let content = sandbox.fs().read("/work/app.py").await.unwrap();
    sandbox.fs().mkdir("/work/out").await.unwrap();
    sandbox
        .fs()
        .symlink("/work/out", "/work/link")
        .await
        .unwrap();

    assert!(output.status().success);
    assert_eq!(content.as_ref(), b"file-contents");
    assert_eq!(gateway.upgrades(), 1);
}

#[tokio::test]
async fn abandoned_write_stream_closes_its_websocket() {
    let mut gateway = FakeGateway::start().await;
    let sandbox = gateway.sandbox();

    let sink = sandbox.fs().write_stream("/work/partial").await.unwrap();
    sink.write(b"partial").await.unwrap();
    drop(sink);
    gateway.expect_close().await;

    let output = sandbox.exec("true", Vec::<String>::new()).await.unwrap();
    assert!(output.status().success);
    assert_eq!(gateway.upgrades(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn back_to_back_commands_always_find_the_connection_waiting() {
    let hello = Ready {
        exec_limits: Some(Default::default()),
        ..Default::default()
    };
    let gateway = FakeGateway::start_with(hello).await;
    let sandbox = gateway.sandbox();

    for round in 0..200 {
        let cmd = if round % 2 == 0 { "true" } else { "echo" };
        let output = sandbox.exec(cmd, Vec::<String>::new()).await.unwrap();
        assert!(output.status().success);
    }

    assert_eq!(gateway.upgrades(), 1);
}

#[tokio::test]
async fn stop_and_restart_evict_waiting_agent_connections() {
    let mut gateway = FakeGateway::start().await;
    let sandbox = gateway.sandbox();

    assert!(
        sandbox
            .exec("true", Vec::<String>::new())
            .await
            .unwrap()
            .status()
            .success
    );
    assert_eq!(gateway.upgrades(), 1);

    // Restarting invalidates the session and closes the idle socket immediately.
    let restarted = sandbox.restart().await.unwrap();
    gateway.expect_close().await;
    assert!(
        restarted
            .exec("true", Vec::<String>::new())
            .await
            .unwrap()
            .status()
            .success
    );
    assert_eq!(gateway.upgrades(), 2);

    // Stopping also invalidates the session and closes any waiting socket.
    restarted.stop().await.unwrap();
    gateway.expect_close().await;
    assert!(gateway.stopped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn unbound_and_other_name_dials_still_resolve_by_name() {
    for bound in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = crate::test_support::cloud_backend(
            format!("http://{}", listener.local_addr().unwrap()),
            "test-key",
        )
        .unwrap();
        let backend: Arc<dyn Context> = if bound {
            backend
                .with_agent_identity("original-name", "original-id")
                .unwrap()
        } else {
            Arc::new(backend)
        };
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
                assert!(request.len() < 16_384);
            }
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            String::from_utf8(request)
                .unwrap()
                .lines()
                .next()
                .unwrap()
                .to_owned()
        });
        assert!(
            backend
                .dial_agent("current-name", Duration::from_secs(2))
                .await
                .is_err()
        );
        assert_eq!(
            server.await.unwrap(),
            "GET /v1/sandboxes/by-name/current-name HTTP/1.1"
        );
    }
}

#[tokio::test]
async fn stalled_cloud_upgrade_timeout_and_cancellation_close_transport() {
    for cancel in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = crate::test_support::cloud_backend(
            format!("http://{}", listener.local_addr().unwrap()),
            "test-key",
        )
        .unwrap()
        .with_agent_identity("sandbox", "captured-id")
        .unwrap();
        let (accepted, ready) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
                assert!(request.len() < 16_384);
            }
            accepted.send(()).unwrap();
            stream.read(&mut [0u8; 1]).await.unwrap()
        });
        let mut dial = backend.dial_agent("sandbox", Duration::from_millis(500));
        tokio::select! {
            result = &mut dial => panic!("dial ended before upgrade stall: {:?}", result.err()),
            result = ready => result.unwrap(),
        }
        if cancel {
            drop(dial);
        } else {
            let error = dial.await.err().expect("stalled upgrade must time out");
            assert!(
                error
                    .to_string()
                    .contains("timed out connecting to cloud sandbox agent")
            );
            assert!(error.to_string().contains("stage: websocket"));
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap(),
            0,
        );
    }
}

#[tokio::test]
async fn stalled_agent_handshake_reports_phase_and_closes_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = crate::test_support::cloud_backend(
        format!("http://{}", listener.local_addr().unwrap()),
        "test-key",
    )
    .unwrap()
    .with_agent_identity("sandbox", "captured-id")
    .unwrap();
    let (upgraded, ready) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        upgraded.send(()).unwrap();
        while let Some(message) = socket.next().await {
            if message.is_err() {
                break;
            }
        }
    });
    let mut dial = backend.dial_agent("sandbox", Duration::from_millis(500));
    tokio::select! {
        result = &mut dial => panic!("dial ended before handshake stall: {:?}", result.err()),
        result = ready => result.unwrap(),
    }
    let error = dial.await.err().expect("silent agent must time out");
    let message = error.to_string();
    assert!(
        message.contains("handshake") && message.contains("timed out"),
        "{error}"
    );
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn repeat_exec_shell_and_fs_skip_control_plane_lookups() {
    let gateway = FakeGateway::start().await;
    let sandbox = gateway.sandbox();

    for _ in 0..3 {
        assert!(
            sandbox
                .exec("true", Vec::<String>::new())
                .await
                .unwrap()
                .status()
                .success
        );
    }
    assert!(sandbox.shell("echo ok").await.unwrap().status().success);
    sandbox.fs().mkdir("/work").await.unwrap();
    sandbox.fs().symlink("/work", "/link").await.unwrap();

    assert_eq!(gateway.control_requests(), 0);
    assert_eq!(gateway.upgrades(), 1);
}

#[tokio::test]
async fn stop_invalidates_cached_readiness_so_next_exec_restarts() {
    let mut gateway = FakeGateway::start().await;
    let sandbox = gateway.sandbox();

    assert!(
        sandbox
            .exec("true", Vec::<String>::new())
            .await
            .unwrap()
            .status()
            .success
    );
    assert_eq!(gateway.control_requests(), 0);
    assert_eq!(gateway.upgrades(), 1);

    sandbox.stop().await.unwrap();
    gateway.expect_close().await;
    assert!(gateway.stopped.load(Ordering::SeqCst));

    // Next exec sees the invalidated session, starts the sandbox, and caches again.
    assert!(
        sandbox
            .exec("true", Vec::<String>::new())
            .await
            .unwrap()
            .status()
            .success
    );
    assert!(!gateway.stopped.load(Ordering::SeqCst));
    let control_after_restart = gateway.control_requests();

    assert!(
        sandbox
            .exec("true", Vec::<String>::new())
            .await
            .unwrap()
            .status()
            .success
    );
    assert_eq!(gateway.control_requests(), control_after_restart);
    assert_eq!(gateway.upgrades(), 2);
}

#[tokio::test]
async fn external_stop_recovers_transparently_on_next_exec_and_fs() {
    let mut gateway = FakeGateway::start().await;
    let sandbox = gateway.sandbox();

    assert!(
        sandbox
            .exec("true", Vec::<String>::new())
            .await
            .unwrap()
            .status()
            .success
    );
    assert_eq!(gateway.control_requests(), 0);

    // Simulate an external stop: gateway closes the idle socket and rejects new upgrades with 409.
    gateway.stop_externally().await;
    assert!(
        sandbox
            .exec("true", Vec::<String>::new())
            .await
            .unwrap()
            .status()
            .success
    );
    assert!(!gateway.stopped.load(Ordering::SeqCst));
    let control_after_exec_recovery = gateway.control_requests();
    assert!(control_after_exec_recovery > 0);

    // Subsequent exec skips control-plane lookups again.
    assert!(
        sandbox
            .exec("true", Vec::<String>::new())
            .await
            .unwrap()
            .status()
            .success
    );
    assert_eq!(gateway.control_requests(), control_after_exec_recovery);

    // Same transparent recovery on filesystem operations.
    gateway.stop_externally().await;
    sandbox.fs().mkdir("/recovered").await.unwrap();
    assert!(!gateway.stopped.load(Ordering::SeqCst));
    let control_after_fs_recovery = gateway.control_requests();
    assert!(control_after_fs_recovery > control_after_exec_recovery);

    sandbox.fs().mkdir("/recovered/sub").await.unwrap();
    assert_eq!(gateway.control_requests(), control_after_fs_recovery);
}

#[tokio::test]
async fn unstarted_cloud_create_prepares_before_first_exec() {
    let gateway = FakeGateway::start().await;
    gateway.stopped.store(true, Ordering::SeqCst);
    let backend = crate::test_support::cloud_backend(gateway.url.clone(), "test-key").unwrap();
    let cloud: CloudCreateSandboxResponse = serde_json::from_value(serde_json::json!({
        "id": "sandbox-id",
        "org_id": "test-org",
        "name": "sandbox",
        "slug": "sandbox",
        "status": "created",
        "ephemeral": false,
        "created_at": "2026-11-15T00:00:00Z"
    }))
    .unwrap();
    let sandbox = Sandbox::from_cloud(Arc::new(backend), cloud, SandboxConfig::default());

    assert!(
        sandbox
            .exec("true", Vec::<String>::new())
            .await
            .unwrap()
            .status()
            .success
    );
    assert!(!gateway.stopped.load(Ordering::SeqCst));
    assert!(gateway.control_requests() > 0);
}

#[tokio::test]
async fn prepared_agent_calls_keep_captured_identity_without_name_lookup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut paths = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let byte = stream.read_u8().await.unwrap();
                request.push(byte);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
                assert!(request.len() < 16_384);
            }
            let request = String::from_utf8(request).unwrap();
            paths.push(request.lines().next().unwrap().to_owned());
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        }
        paths
    });
    let backend: Arc<dyn Context> =
        Arc::new(crate::test_support::cloud_backend(url, "test-key").unwrap());
    let make_handle = |backend, id: &str| {
        Sandbox::from_cloud_state(
            backend,
            SandboxRemoteState {
                id: id.to_owned(),
                org_id: "test-org".to_owned(),
                created_at: chrono::Utc::now(),
            },
            "reused-name".to_owned(),
            SandboxConfig::default(),
        )
    };
    let original = make_handle(backend, "original-id");
    let replacement = make_handle(original.backend().clone(), "replacement-id");
    assert!(matches!(
        original.exec("node", ["-v"]).await,
        Err(MicrosandboxError::SandboxNotFound(_))
    ));
    assert!(matches!(
        replacement.exec("node", ["-v"]).await,
        Err(MicrosandboxError::SandboxNotFound(_))
    ));
    assert!(matches!(
        original.fs().stat("/tmp").await,
        Err(MicrosandboxError::SandboxNotFound(_))
    ));
    let paths = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        paths,
        [
            "GET /v1/sandboxes/original-id/agent HTTP/1.1",
            "GET /v1/sandboxes/replacement-id/agent HTTP/1.1",
            "GET /v1/sandboxes/original-id/agent HTTP/1.1",
        ]
    );
}

#[tokio::test]
async fn inline_fs_uses_single_rpc_on_pooled_connection() {
    let hello = Ready {
        fs_inline_max_bytes: Some(1024),
        ..Default::default()
    };
    let gateway = FakeGateway::start_with_version(hello, Some(PROTOCOL_VERSION)).await;
    let sandbox = gateway.sandbox();

    sandbox.fs().write("/work/small.txt", b"hi").await.unwrap();
    let small = sandbox.fs().read("/work/small.txt").await.unwrap();

    assert_eq!(small.as_ref(), b"inline-contents");
    assert_eq!(gateway.take_fs_ops(), ["write_file", "read_file"]);
    assert_eq!(gateway.upgrades(), 1);
}

#[tokio::test]
async fn inline_read_falls_back_to_streaming_on_too_large_without_redialing() {
    let hello = Ready {
        fs_inline_max_bytes: Some(1024),
        ..Default::default()
    };
    let gateway = FakeGateway::start_with_version(hello, Some(PROTOCOL_VERSION)).await;
    let sandbox = gateway.sandbox();

    let large = sandbox.fs().read("/work/large.bin").await.unwrap();
    let next = sandbox.fs().read("/work/small.txt").await.unwrap();

    assert_eq!(large.as_ref(), b"file-contents");
    assert_eq!(next.as_ref(), b"inline-contents");
    assert_eq!(
        gateway.take_fs_ops(),
        [
            "read_file",
            "open_file",
            "read",
            "close_handle",
            "read_file"
        ]
    );
    assert_eq!(gateway.upgrades(), 1);
}

#[tokio::test]
async fn inline_write_above_cap_streams_on_pooled_connection() {
    let hello = Ready {
        fs_inline_max_bytes: Some(1024),
        ..Default::default()
    };
    let gateway = FakeGateway::start_with_version(hello, Some(PROTOCOL_VERSION)).await;
    let sandbox = gateway.sandbox();

    sandbox
        .fs()
        .write("/work/over-cap.bin", vec![0x5A; 1025])
        .await
        .unwrap();
    sandbox.fs().write("/work/small.txt", b"ok").await.unwrap();

    assert_eq!(
        gateway.take_fs_ops(),
        ["open_file", "write", "close_handle", "write_file"]
    );
    assert_eq!(gateway.upgrades(), 1);
}

#[tokio::test]
async fn inline_read_guest_error_returns_healthy_connection_to_pool() {
    let hello = Ready {
        fs_inline_max_bytes: Some(1024),
        ..Default::default()
    };
    let gateway = FakeGateway::start_with_version(hello, Some(PROTOCOL_VERSION)).await;
    let sandbox = gateway.sandbox();

    let err = sandbox.fs().read("/work/missing.txt").await.unwrap_err();
    let after_err = sandbox.fs().read("/work/small.txt").await.unwrap();

    assert!(matches!(err, MicrosandboxError::SandboxFsOps(_)));
    assert_eq!(after_err.as_ref(), b"inline-contents");
    assert_eq!(gateway.take_fs_ops(), ["read_file", "read_file"]);
    assert_eq!(gateway.upgrades(), 1);
}

#[tokio::test]
async fn inline_fs_malformed_or_over_cap_reply_closes_pooled_connection() {
    let hello = Ready {
        fs_inline_max_bytes: Some(1024),
        ..Default::default()
    };
    let mut gateway = FakeGateway::start_with_version(hello, Some(PROTOCOL_VERSION)).await;
    let sandbox = gateway.sandbox();

    let err = sandbox.fs().read("/work/malformed.txt").await.unwrap_err();
    assert!(matches!(err, MicrosandboxError::SandboxFsOps(_)));
    gateway.expect_close().await;

    let err = sandbox
        .fs()
        .read("/work/over-cap-reply.bin")
        .await
        .unwrap_err();
    assert!(matches!(err, MicrosandboxError::SandboxFsOps(_)));
    gateway.expect_close().await;

    let err = sandbox
        .fs()
        .write("/work/malformed-write.txt", b"hi")
        .await
        .unwrap_err();
    assert!(matches!(err, MicrosandboxError::SandboxFsOps(_)));
    gateway.expect_close().await;

    let recovered = sandbox.fs().read("/work/small.txt").await.unwrap();
    assert_eq!(recovered.as_ref(), b"inline-contents");
    assert_eq!(gateway.upgrades(), 4);
}

#[tokio::test]
async fn inline_fs_fails_closed_when_capability_absent_or_zero() {
    for cap in [None, Some(0)] {
        let hello = Ready {
            fs_inline_max_bytes: cap,
            ..Default::default()
        };
        let gateway = FakeGateway::start_with_version(hello, Some(PROTOCOL_VERSION)).await;
        let sandbox = gateway.sandbox();

        sandbox.fs().write("/work/a.txt", b"small").await.unwrap();
        let data = sandbox.fs().read("/work/a.txt").await.unwrap();

        assert_eq!(data.as_ref(), b"file-contents");
        assert_eq!(
            gateway.take_fs_ops(),
            [
                "open_file",
                "write",
                "close_handle",
                "open_file",
                "read",
                "close_handle",
            ]
        );
        assert_eq!(gateway.upgrades(), 1);
    }
}

#[tokio::test]
async fn inline_fs_falls_back_to_streaming_on_gen_11_peer_even_with_cap_advertised() {
    let hello = Ready {
        fs_inline_max_bytes: Some(microsandbox_protocol::fs::FS_INLINE_MAX_BYTES as u32),
        ..Default::default()
    };
    let gateway = FakeGateway::start_with_version(hello, Some(11)).await;
    let sandbox = gateway.sandbox();

    sandbox.fs().write("/work/a.txt", b"small").await.unwrap();
    let data = sandbox.fs().read("/work/a.txt").await.unwrap();

    assert_eq!(data.as_ref(), b"file-contents");
    assert_eq!(
        gateway.take_fs_ops(),
        [
            "open_file",
            "write",
            "close_handle",
            "open_file",
            "read",
            "close_handle",
        ]
    );
    assert_eq!(gateway.upgrades(), 1);
}

#[tokio::test]
async fn filesystem_bulk_read_window_tracks_ready_capability() {
    for (version, advertised, expected) in [
        (13, None, DEFAULT_BULK_WINDOW),
        (
            PROTOCOL_VERSION,
            Some(DEFAULT_FILESYSTEM_BULK_WINDOW),
            DEFAULT_FILESYSTEM_BULK_WINDOW,
        ),
        (
            PROTOCOL_VERSION,
            Some(MAX_BULK_WINDOW),
            DEFAULT_FILESYSTEM_BULK_WINDOW,
        ),
    ] {
        let hello = Ready {
            fs_stream_buffer_bytes: advertised,
            ..Default::default()
        };
        let gateway = FakeGateway::start_with_version(hello, Some(version)).await;
        let sandbox = gateway.sandbox();

        let data = sandbox.fs().read("/work/a.txt").await.unwrap();
        assert_eq!(data.as_ref(), b"file-contents");
        assert_eq!(gateway.take_fs_read_bulk_windows(), [expected]);
    }
}
