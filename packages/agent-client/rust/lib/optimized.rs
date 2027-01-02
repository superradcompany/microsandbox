//! Client for connecting to a microsandbox agent relay.
//!
//! [`AgentClient`] communicates with `agentd` through an agent relay transport.
//! During connection, the relay assigns a non-overlapping correlation ID range
//! and sends the cached `core.ready` payload so the client can begin issuing
//! commands immediately. Unix domain sockets are available with the `uds`
//! feature on Unix hosts, Windows named pipes are available with the
//! `named-pipe` feature on Windows hosts, and the `stream` feature drives the client over any
//! `AsyncRead + AsyncWrite` byte stream (e.g. a caller-owned, pre-authenticated
//! transport adapted to bytes).
//!
//! Two API tiers share one socket and one reader task:
//!
//! - **Raw** ([`request_raw`](AgentClient::request_raw),
//!   [`stream_raw`](AgentClient::stream_raw),
//!   [`send_raw`](AgentClient::send_raw)) — exchange [`RawFrame`]s. The client
//!   handles framing and correlation IDs; CBOR encoding/decoding is left to the
//!   caller. Use this when wrapping the client for other languages.
//! - **Typed** ([`request`](AgentClient::request),
//!   [`stream`](AgentClient::stream), [`send`](AgentClient::send)) — same
//!   primitives over [`Message`]; the SDK serializes payloads with CBOR.

use std::collections::HashMap;
#[cfg(feature = "stream")]
use std::future::Future;
#[cfg(any(all(feature = "named-pipe", windows), all(feature = "uds", unix)))]
use std::path::Path;
#[cfg(feature = "stream")]
use std::pin::Pin;
use std::sync::{Arc, atomic::AtomicU32};
#[cfg(feature = "stream")]
use std::time::Duration;

#[cfg(feature = "stream")]
use microsandbox_protocol::codec::MAX_FRAME_SIZE;
use microsandbox_protocol::message::FLAG_BULK;
#[cfg(feature = "stream")]
use microsandbox_protocol::message::FLAG_TERMINAL;
use microsandbox_protocol::{
    bulk::{
        BULK_PROTOCOL_VERSION, BulkCancel, BulkCredit, BulkFlow, BulkKind, BulkRecord,
        MAX_BULK_RECORD_PAYLOAD,
    },
    codec::{self, RawFrame},
    core::Ready,
    exec::MAX_EXEC_CONTROL_BYTES,
    message::{FRAME_HEADER_SIZE, Message, MessageType, PROTOCOL_VERSION},
};
use serde::Serialize;
#[cfg(feature = "stream")]
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(all(feature = "uds", unix))]
use tokio::net::UnixStream;
#[cfg(all(feature = "named-pipe", windows))]
use tokio::net::windows::named_pipe::ClientOptions;
#[cfg(all(feature = "stream", feature = "uds", unix))]
use tokio::sync::watch;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
#[cfg(feature = "stream")]
use tokio::time::Instant;

use super::error::{AgentClientError, AgentClientResult};
#[cfg(all(feature = "uds", unix))]
use super::local_shm::{
    LOCAL_SHM_FORMAT_V1, LocalBulkRelease, LocalShmClient, LocalShmFrame, LocalShmUpgrade,
    PreparedLocalBulk, SharedArenaConsumer, SharedArenaProducer, decode_local_body,
    encode_local_bulk_ref, encode_local_bulk_release, local_upgrade_request_frame,
    receive_local_shm_upgrade,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default handshake timeout used by [`AgentClient::connect`].
#[cfg(feature = "stream")]
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(all(feature = "named-pipe", windows))]
const WINDOWS_PIPE_CONNECT_RETRY: Duration = Duration::from_millis(10);

#[cfg(feature = "stream")]
/// Eight maximum-sized generation-6 frames bound queued writes at 32 MiB.
const WRITER_QUEUE_CAPACITY: usize = 8;
const REQUEST_QUEUE_CAPACITY: usize = 1;
/// Four slots per channel (9 total across inbound + decode task + typed channel) hold a full
/// 16 MiB filesystem bulk read window (6 × 3 MiB records + finish + response) without stalling
/// the shared client reader loop on unread streams.
const STREAM_QUEUE_CAPACITY: usize = 4;

const LEGACY_PROTOCOL_VERSION: u8 = 1;
// TODO(upgrade-0.6): Remove in 0.6.x or later once live-sandbox
// compatibility for versions before 0.5 is no longer supported.
#[cfg(feature = "stream")]
const LEGACY_RELAY_ID_RANGE_STEP: u32 = u32::MAX / 16;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Agent protocol generation spoken by a connected sandbox relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentProtocol {
    /// Current protocol generation.
    Current,

    /// pre-0.5 microsandbox relay handshake and agent protocol.
    ///
    /// TODO(upgrade-0.6): Remove in 0.6.x or later once live-sandbox
    /// compatibility for versions before 0.5 is no longer supported.
    LegacyV1,
}

/// One decoded frame from a generation-aware streaming correlation.
#[derive(Debug, Clone)]
pub enum AgentFrame {
    /// CBOR control-plane message.
    Control(Message),

    /// Generation-8 raw bulk record.
    Bulk(BulkRecord),
}

/// Client for communicating with agentd through the agent relay.
///
/// See the module-level docs for an overview of the two API tiers.
pub struct AgentClient {
    /// Native-local control only; tunneled streams must never dial a peer's host path.
    exec_controller: Option<crate::ExecController>,
    /// Channel to the transport writer task.
    writer: mpsc::Sender<WriterCommand>,
    /// Channel to the control writer task.
    controls: mpsc::Sender<WriterCommand>,
    /// Next correlation ID to allocate (starts at `id_min`).
    next_id: AtomicU32,
    /// Lower bound (inclusive) of the assigned ID range.
    id_min: u32,
    /// Upper bound (exclusive) of the assigned ID range.
    id_max: u32,
    /// Agent protocol generation for this connection.
    protocol: AgentProtocol,
    /// Negotiated protocol generation: `min(our PROTOCOL_VERSION, the
    /// generation the sandbox echoed in its `core.ready` frame)`. Drives the
    /// capability gate on the typed send path. Distinct from [`Self::protocol`],
    /// which selects the wire codec; see `VERSIONING.md`.
    negotiated_version: u8,
    /// Pending response channels keyed by correlation ID.
    pending: Arc<Mutex<HashMap<u32, CorrelationRoute>>>,
    /// Background reader task handle.
    reader_handle: JoinHandle<()>,
    /// Background writer task handle.
    writer_handle: JoinHandle<()>,
    /// Cached `core.ready` frame body (raw CBOR bytes) from the relay handshake.
    ready_body: Vec<u8>,
    /// Decoded `core.ready` payload from the relay handshake.
    ready: Ready,
    /// Optional SDK-to-runtime arena producer selected on this Unix connection.
    #[cfg(all(feature = "uds", unix))]
    local_outbound: Option<SharedArenaProducer>,
}

#[cfg(feature = "stream")]
struct AgentHandshake {
    id_min: u32,
    id_max: u32,
    protocol: AgentProtocol,
    negotiated_version: u8,
    ready_body: Vec<u8>,
    ready: Ready,
}

#[cfg_attr(not(feature = "stream"), allow(dead_code))]
struct WriterCommand {
    frame: WriterFrame,
    ack: oneshot::Sender<AgentClientResult<()>>,
}

#[cfg_attr(not(feature = "stream"), allow(dead_code))]
enum WriterFrame {
    Control(RawFrame),
    Bulk(BulkRecord),
    #[cfg(all(feature = "uds", unix))]
    LocalBulk(PreparedLocalBulk),
}

/// One decoded transport item before the caller chooses its raw or typed API view.
enum InboundFrame {
    Raw(RawFrame),
    #[cfg(all(feature = "uds", unix))]
    Bulk(BulkRecord),
}

/// Local dispatch state retained through the terminal result of a cancellation.
struct CorrelationRoute {
    tx: mpsc::Sender<InboundFrame>,
    state: CorrelationState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CorrelationState {
    Active,
    Cancelling,
}

#[cfg(feature = "stream")]
trait HandshakeReader {
    fn read_exact_handshake<'a>(
        &'a mut self,
        out: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = AgentClientResult<()>> + Send + 'a>>;

    fn read_frame_handshake<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = AgentClientResult<RawFrame>> + Send + 'a>>;
}

//--------------------------------------------------------------------------------------------------
// Methods: Connection lifecycle
//--------------------------------------------------------------------------------------------------

impl AgentProtocol {
    fn version(self) -> u8 {
        match self {
            Self::Current => PROTOCOL_VERSION,
            Self::LegacyV1 => LEGACY_PROTOCOL_VERSION,
        }
    }
}

impl InboundFrame {
    fn id(&self) -> u32 {
        match self {
            Self::Raw(frame) => frame.id,
            #[cfg(all(feature = "uds", unix))]
            Self::Bulk(record) => record.id,
        }
    }

    fn flags(&self) -> u8 {
        match self {
            Self::Raw(frame) => frame.flags,
            #[cfg(all(feature = "uds", unix))]
            Self::Bulk(_) => FLAG_BULK,
        }
    }

    fn into_raw_frame(self) -> AgentClientResult<RawFrame> {
        match self {
            Self::Raw(frame) => Ok(frame),
            #[cfg(all(feature = "uds", unix))]
            Self::Bulk(record) => {
                let mut body = Vec::with_capacity(12 + record.payload.len());
                body.push(record.kind as u8);
                body.push(record.flow as u8);
                body.extend_from_slice(&[0, 0]);
                body.extend_from_slice(&record.offset.to_be_bytes());
                body.extend_from_slice(&record.payload);
                Ok(RawFrame {
                    id: record.id,
                    flags: FLAG_BULK,
                    body,
                })
            }
        }
    }
}

impl AgentClient {
    /// Connect to a local agent relay using the default 10s handshake timeout.
    ///
    /// Uses a Unix domain socket on Unix when the `uds` feature is enabled, and
    /// a Windows named pipe on Windows when the `named-pipe` feature is enabled.
    #[cfg(any(all(feature = "named-pipe", windows), all(feature = "uds", unix)))]
    pub async fn connect(sock_path: impl AsRef<Path>) -> AgentClientResult<Self> {
        Self::connect_with_timeout(sock_path, DEFAULT_HANDSHAKE_TIMEOUT).await
    }

    /// Connect to a local agent relay using an explicit handshake timeout.
    #[cfg(any(all(feature = "named-pipe", windows), all(feature = "uds", unix)))]
    pub async fn connect_with_timeout(
        sock_path: impl AsRef<Path>,
        timeout: Duration,
    ) -> AgentClientResult<Self> {
        let deadline = Instant::now() + timeout;
        Self::connect_with_deadline(sock_path, deadline).await
    }

    /// Connect with an explicit handshake deadline.
    ///
    /// `deadline` bounds both handshake reads. Without it, an accepted
    /// connection that stalls (e.g. a sandbox alive but wedged before
    /// writing the handshake bytes) would block this call indefinitely.
    #[cfg(any(all(feature = "named-pipe", windows), all(feature = "uds", unix)))]
    pub async fn connect_with_deadline(
        sock_path: impl AsRef<Path>,
        deadline: Instant,
    ) -> AgentClientResult<Self> {
        let sock_path = sock_path.as_ref();
        #[cfg(all(feature = "uds", unix))]
        {
            let stream = connect_local_stream(sock_path, deadline).await?;
            let mut client = match Self::connect_uds_stream_with_deadline(stream, deadline, true)
                .await
            {
                Ok(client) => client,
                Err(AgentClientError::LocalTransport(error)) if Instant::now() < deadline => {
                    // No operation exists yet, so a fresh connection is the only safe fallback
                    // after a malformed or interrupted ancillary-data exchange.
                    tracing::warn!(%error, "agent client: local shared-arena upgrade failed; reconnecting in-band");
                    let stream = connect_local_stream(sock_path, deadline).await?;
                    Self::connect_uds_stream_with_deadline(stream, deadline, false).await?
                }
                Err(error) => return Err(error),
            };
            client.exec_controller = crate::ExecController::from_ready_body(&client.ready_body)?;
            Ok(client)
        }
        #[cfg(all(feature = "named-pipe", windows))]
        {
            let stream = connect_local_stream(sock_path, deadline).await?;
            let mut client = Self::connect_stream_with_deadline(stream, deadline).await?;
            client.exec_controller = crate::ExecController::from_ready_body(&client.ready_body)?;
            Ok(client)
        }
    }

    /// Connect to a local relay without negotiating shared-memory buffers.
    ///
    /// Bulk payloads remain on the socket or named pipe, even when the peer
    /// advertises a shared-arena transport. Exec signals still use the advertised
    /// control endpoint, as with [`Self::connect_with_deadline`]. The deadline
    /// bounds the handshake. Existing connect methods keep automatic selection.
    #[cfg(any(all(feature = "named-pipe", windows), all(feature = "uds", unix)))]
    pub async fn connect_in_band_with_deadline(
        sock_path: impl AsRef<Path>,
        deadline: Instant,
    ) -> AgentClientResult<Self> {
        let stream = connect_local_stream(sock_path.as_ref(), deadline).await?;
        #[cfg(all(feature = "uds", unix))]
        let mut client = Self::connect_uds_stream_with_deadline(stream, deadline, false).await?;
        #[cfg(all(feature = "named-pipe", windows))]
        let mut client = Self::connect_stream_with_deadline(stream, deadline).await?;
        client.exec_controller = crate::ExecController::from_ready_body(&client.ready_body)?;
        Ok(client)
    }

    /// Connect over an arbitrary byte-stream transport using the default 10s
    /// handshake timeout.
    ///
    /// The stream must be a transparent pipe to the agent relay: the relay's
    /// `[id_min][id_max]` + `core.ready` prologue and the framed protocol that
    /// follows flow over it verbatim. This is the injection point for
    /// caller-owned transports — e.g. a pre-authenticated WebSocket adapted to
    /// bytes — so the caller owns the dial and its credentials and this crate
    /// stays transport- (and dependency-) agnostic.
    #[cfg(feature = "stream")]
    pub async fn connect_stream<S>(stream: S) -> AgentClientResult<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_stream_with_timeout(stream, DEFAULT_HANDSHAKE_TIMEOUT).await
    }

    /// Connect over an arbitrary byte-stream transport using an explicit
    /// handshake timeout.
    #[cfg(feature = "stream")]
    pub async fn connect_stream_with_timeout<S>(
        stream: S,
        timeout: Duration,
    ) -> AgentClientResult<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let deadline = Instant::now() + timeout;
        Self::connect_stream_with_deadline(stream, deadline).await
    }

    /// Connect over an arbitrary byte-stream transport with an explicit
    /// handshake deadline.
    ///
    /// `deadline` bounds both handshake reads so an accepted-but-stalled
    /// transport cannot block this call indefinitely.
    #[cfg(feature = "stream")]
    pub async fn connect_stream_with_deadline<S>(
        stream: S,
        deadline: Instant,
    ) -> AgentClientResult<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, writer) = tokio::io::split(stream);
        let handshake = perform_handshake(&mut reader, deadline).await?;
        #[cfg(all(feature = "uds", unix))]
        {
            finish_connection(reader, writer, handshake, None).await
        }
        #[cfg(not(all(feature = "uds", unix)))]
        {
            finish_connection(reader, writer, handshake).await
        }
    }

    #[cfg(all(feature = "uds", unix))]
    async fn connect_uds_stream_with_deadline(
        mut stream: UnixStream,
        deadline: Instant,
        allow_local: bool,
    ) -> AgentClientResult<Self> {
        let handshake = perform_handshake(&mut stream, deadline).await?;
        let selected = allow_local
            && handshake
                .ready
                .local_transport
                .as_ref()
                .and_then(|capability| capability.select_supported(LOCAL_SHM_FORMAT_V1))
                == Some(LOCAL_SHM_FORMAT_V1);
        let local = if selected {
            tokio::time::timeout_at(
                deadline,
                codec::write_raw_frame(&mut stream, &local_upgrade_request_frame()),
            )
            .await
            .map_err(|_| {
                AgentClientError::LocalTransport("upgrade request write timed out".into())
            })?
            .map_err(|error| AgentClientError::LocalTransport(error.to_string()))?;
            match tokio::time::timeout_at(deadline, receive_local_shm_upgrade(&stream))
                .await
                .map_err(|_| {
                    AgentClientError::LocalTransport("descriptor acknowledgement timed out".into())
                })?
                .map_err(|error| AgentClientError::LocalTransport(error.to_string()))?
            {
                LocalShmUpgrade::Accepted(fds) => Some(
                    LocalShmClient::from_fds(fds)
                        .map_err(|error| AgentClientError::LocalTransport(error.to_string()))?,
                ),
                LocalShmUpgrade::Rejected => None,
            }
        } else {
            None
        };

        // Two descriptors for the same SOCK_STREAM allow independent Tokio read and write tasks
        // while SCM_RIGHTS remains confined to the completed pre-task upgrade above.
        let std_reader = stream.into_std()?;
        let std_writer = std_reader.try_clone()?;
        let reader = UnixStream::from_std(std_reader)?;
        let writer = UnixStream::from_std(std_writer)?;
        finish_connection(reader, writer, handshake, local).await
    }

    /// Abort a corrupt connection and wake all pending operations, including shared owners.
    pub async fn abort(&self) {
        self.reader_handle.abort();
        self.writer_handle.abort();
        self.pending.lock().await.clear();
    }

    /// Whether the transport has stopped carrying frames.
    ///
    /// True once the peer closed the connection, an I/O error ended either transport task, or
    /// [`abort`](Self::abort) was called. A closed client never recovers, so an owner that keeps
    /// one across operations should replace it.
    pub fn is_closed(&self) -> bool {
        self.reader_handle.is_finished() || self.writer_handle.is_finished()
    }

    /// Whether this connection has exhausted its relay-assigned correlation ID range.
    ///
    /// Once true, every further request on this client will fail with
    /// [`AgentClientError::IdRangeExhausted`], so a pool should drop it instead of reusing it.
    pub fn is_exhausted(&self) -> bool {
        let next = self.next_id.load(std::sync::atomic::Ordering::Relaxed);
        next == 0 || next < self.id_min || next >= self.id_max
    }

    /// Close the connection. Drops the writer and aborts the reader task;
    /// any in-flight requests resolve with [`AgentClientError::Closed`].
    pub async fn close(self) {
        // Drop runs: reader aborts via Drop impl, writer closes when the
        // last Arc reference dies. Senders in `pending` drop with self,
        // resolving outstanding waiters.
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: Raw transport (CBOR-blind)
//--------------------------------------------------------------------------------------------------

impl AgentClient {
    /// One-shot raw request: alloc id, send a frame with `(flags, body)`,
    /// await one response frame with the matching id.
    ///
    /// Use this for protocol RPCs that produce exactly one terminal response
    /// (e.g. `FsRequest` → `FsResponse`).
    pub async fn request_raw(&self, flags: u8, body: Vec<u8>) -> AgentClientResult<RawFrame> {
        let (tx, mut rx) = mpsc::channel(REQUEST_QUEUE_CAPACITY);
        let id = self.reserve_id(tx).await?;

        if let Err(e) = self.write_frame_owned(id, flags, body).await {
            self.pending.lock().await.remove(&id);
            return Err(e);
        }

        let frame = rx
            .recv()
            .await
            .ok_or(AgentClientError::ReaderClosed(id))?
            .into_raw_frame()?;
        self.pending.lock().await.remove(&id);
        Ok(frame)
    }

    /// Open a streaming raw session: alloc id, register a subscription,
    /// send the opening frame, return `(id, receiver)`.
    ///
    /// The receiver yields every frame the relay forwards for this `id`
    /// until a frame with [`FLAG_TERMINAL`] arrives or the receiver is dropped.
    /// Use [`send_raw`](Self::send_raw) with the returned id to send
    /// follow-up frames within the session.
    pub async fn stream_raw(
        &self,
        flags: u8,
        body: Vec<u8>,
    ) -> AgentClientResult<(u32, mpsc::Receiver<RawFrame>)> {
        let (id, inbound_rx) = self.open_inbound_stream(flags, body).await?;
        let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAPACITY);
        tokio::spawn(materialize_raw_stream_task(inbound_rx, tx));
        Ok((id, rx))
    }

    async fn open_inbound_stream(
        &self,
        flags: u8,
        body: Vec<u8>,
    ) -> AgentClientResult<(u32, mpsc::Receiver<InboundFrame>)> {
        let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAPACITY);
        let id = self.reserve_id(tx).await?;

        if let Err(e) = self.write_frame_owned(id, flags, body).await {
            self.pending.lock().await.remove(&id);
            return Err(e);
        }

        Ok((id, rx))
    }

    /// Send a follow-up raw frame on an existing correlation id.
    ///
    /// Use for messages that belong to a session started via
    /// [`stream_raw`](Self::stream_raw) (e.g. `ExecStdin`, `ExecSignal`,
    /// `ExecResize`, `FsData` chunks).
    pub async fn send_raw(&self, id: u32, flags: u8, body: &[u8]) -> AgentClientResult<()> {
        self.write_frame(id, flags, body).await
    }

    /// Remove a streaming correlation from local dispatch after its peer has been told to stop.
    pub async fn forget_stream(&self, id: u32) {
        self.pending.lock().await.remove(&id);
    }

    /// The cached `core.ready` handshake frame body bytes (CBOR-encoded).
    ///
    /// Useful for bindings that want to deserialize the ready payload with
    /// their own CBOR tooling. For typed access, use [`ready`](Self::ready).
    pub fn ready_bytes(&self) -> &[u8] {
        &self.ready_body
    }

    /// Agent protocol generation for this connection.
    pub fn protocol(&self) -> AgentProtocol {
        self.protocol
    }

    /// Returns `true` if this connection is using the legacy pre-0.5 protocol.
    pub fn is_legacy_protocol(&self) -> bool {
        self.protocol == AgentProtocol::LegacyV1
    }

    /// The negotiated protocol generation for this connection: the lower of what
    /// this client speaks and what the sandbox advertised at handshake.
    pub fn negotiated_version(&self) -> u8 {
        self.negotiated_version
    }

    /// The runtime's self-reported package version, taken from its `core.ready`
    /// frame. Empty when the runtime predates this field (an older agent), in
    /// which case fall back to the generation for diagnostics.
    pub fn agent_version(&self) -> &str {
        &self.ready.agent_version
    }

    /// Whether the connected sandbox is new enough to handle the given message
    /// type. The single source of truth for feature gating: callers that can't
    /// gate by sending (e.g. the SSH/SFTP layer) consult this instead of
    /// inspecting the protocol generation directly.
    pub fn supports(&self, t: MessageType) -> bool {
        t.min_protocol_version() <= self.negotiated_version
    }

    /// Reject a message type the connected sandbox is too old to handle, against
    /// this connection's negotiated generation. Fails before any bytes are sent,
    /// so only that one operation fails and the session continues.
    pub fn ensure_version_compat(&self, t: MessageType) -> AgentClientResult<()> {
        Self::ensure_version_compat_for(t, self.negotiated_version)
    }

    /// Check a message type against an explicit negotiated generation.
    ///
    /// The single place the rule lives. Exposed for callers that hold the
    /// negotiated generation but not the live client (e.g. the SSH/SFTP layer).
    pub fn ensure_version_compat_for(t: MessageType, negotiated: u8) -> AgentClientResult<()> {
        if t.is_available_at(negotiated) {
            return Ok(());
        }
        Err(AgentClientError::UnsupportedOperation {
            msg_type: t.as_str(),
            needs: t.min_protocol_version(),
            peer: negotiated,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: Typed transport (CBOR-aware)
//--------------------------------------------------------------------------------------------------

impl AgentClient {
    /// One-shot typed request. Flags are derived from the message type.
    pub async fn request<T: Serialize>(
        &self,
        t: MessageType,
        payload: &T,
    ) -> AgentClientResult<Message> {
        self.ensure_version_compat(t)?;
        let flags = t.flags();
        let body = encode_message_body(self.protocol.version(), t, payload)?;
        let frame = self.request_raw(flags, body).await?;
        Ok(codec::raw_frame_to_message(frame)?)
    }

    /// Open a streaming typed session. Flags are derived from the message type.
    /// Returns the assigned id and a typed receiver.
    pub async fn stream<T: Serialize>(
        &self,
        t: MessageType,
        payload: &T,
    ) -> AgentClientResult<(u32, mpsc::Receiver<Message>)> {
        self.ensure_version_compat(t)?;
        let flags = t.flags();
        let body = encode_message_body(self.protocol.version(), t, payload)?;
        let (id, raw_rx) = self.open_inbound_stream(flags, body).await?;

        let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAPACITY);
        tokio::spawn(decode_stream_task(raw_rx, tx));
        Ok((id, rx))
    }

    /// Opens a streaming typed session that can receive both control messages and raw bulk data.
    pub async fn stream_frames<T: Serialize>(
        &self,
        t: MessageType,
        payload: &T,
    ) -> AgentClientResult<(u32, mpsc::Receiver<AgentFrame>)> {
        self.ensure_version_compat(t)?;
        let flags = t.flags();
        let body = encode_message_body(self.protocol.version(), t, payload)?;
        let (id, raw_rx) = self.open_inbound_stream(flags, body).await?;

        let (tx, rx) = mpsc::channel(STREAM_QUEUE_CAPACITY);
        tokio::spawn(decode_frame_stream_task(raw_rx, tx));
        Ok((id, rx))
    }

    /// Send a follow-up typed message on an existing correlation id.
    pub async fn send<T: Serialize>(
        &self,
        id: u32,
        t: MessageType,
        payload: &T,
    ) -> AgentClientResult<()> {
        self.ensure_version_compat(t)?;
        let flags = t.flags();
        let body = encode_message_body(self.protocol.version(), t, payload)?;
        if t == MessageType::ExecSignal
            && let Some(controller) = self.exec_controller.as_ref()
        {
            let envelope = microsandbox_protocol::wire::Envelope::decode(&body)
                .map_err(|error| AgentClientError::Cbor(error.to_string()))?;
            let signal = envelope
                .payload::<microsandbox_protocol::exec::ExecSignal>()
                .map_err(|error| AgentClientError::Cbor(error.to_string()))?;
            // This bypasses the writer FIFO and socket backpressure, while the runtime verifies
            // the original connection and execution before touching the guest correlation.
            return controller.signal(id, signal.signal).await;
        }
        self.write_frame_owned(id, flags, body).await
    }

    /// Send a typed message, committing caller state when the writer accepts it.
    ///
    /// `commit` runs synchronously immediately before enqueueing the frame. If this
    /// future is cancelled beforehand, the callback is dropped without being called.
    /// After committing, cancellation does not retract the queued frame.
    pub async fn send_and_commit<T: Serialize>(
        &self,
        id: u32,
        t: MessageType,
        payload: &T,
        commit: impl FnOnce(),
    ) -> AgentClientResult<()> {
        self.ensure_version_compat(t)?;
        let body = encode_message_body(self.protocol.version(), t, payload)?;
        self.write_frame_and_commit(id, t.flags(), body, commit)
            .await
    }

    /// Sends one generation-8 raw bulk record on an existing correlation.
    pub async fn send_bulk(&self, record: BulkRecord) -> AgentClientResult<()> {
        self.ensure_bulk_supported()?;
        #[cfg(all(feature = "uds", unix))]
        if let Some(producer) = self.local_outbound.as_ref() {
            let prepared = producer
                .prepare(&record)
                .await
                .map_err(|error| AgentClientError::LocalTransport(error.to_string()))?;
            return self
                .write_writer_frame(WriterFrame::LocalBulk(prepared))
                .await;
        }
        self.write_writer_frame(WriterFrame::Bulk(record)).await
    }

    fn ensure_bulk_supported(&self) -> AgentClientResult<()> {
        if self.negotiated_version < BULK_PROTOCOL_VERSION {
            return Err(AgentClientError::UnsupportedOperation {
                msg_type: "raw bulk record",
                needs: BULK_PROTOCOL_VERSION,
                peer: self.negotiated_version,
            });
        }
        Ok(())
    }

    async fn write_writer_frame(&self, frame: WriterFrame) -> AgentClientResult<()> {
        let (ack, written) = oneshot::channel();
        self.writer
            .send(WriterCommand { frame, ack })
            .await
            .map_err(|_| AgentClientError::Closed)?;
        written.await.map_err(|_| AgentClientError::Closed)?
    }

    /// Cancel an entire raw-bulk correlation and retain its route through terminal cleanup.
    pub async fn cancel_bulk(&self, id: u32, cancel: &BulkCancel) -> AgentClientResult<()> {
        if let Some(route) = self.pending.lock().await.get_mut(&id) {
            route.state = CorrelationState::Cancelling;
        }
        self.send(id, MessageType::BulkCancel, cancel).await
    }

    /// Decode the cached handshake `core.ready` payload.
    pub fn ready(&self) -> AgentClientResult<Ready> {
        Ok(self.ready.clone())
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: Internals
//--------------------------------------------------------------------------------------------------

impl AgentClient {
    /// Reserve a unique correlation ID from the relay-assigned range.
    ///
    /// IDs are single-use for this connection. Exhaustion requires reconnecting for a fresh range
    /// incarnation; wrap-around could relabel late raw records as a new operation.
    async fn reserve_id(&self, tx: mpsc::Sender<InboundFrame>) -> AgentClientResult<u32> {
        // Renamed `try_update` in Rust 1.99; keep older toolchains building.
        #[allow(deprecated)]
        let id = self
            .next_id
            .fetch_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |next| (next < self.id_max).then_some(next.saturating_add(1)),
            )
            .map_err(|_| AgentClientError::IdRangeExhausted)?;
        if id == 0 || id < self.id_min {
            return Err(AgentClientError::IdRangeExhausted);
        }

        let replaced = self.pending.lock().await.insert(
            id,
            CorrelationRoute {
                tx,
                state: CorrelationState::Active,
            },
        );
        debug_assert!(
            replaced.is_none(),
            "single-use correlation was already routed"
        );
        Ok(id)
    }

    /// Write a single framed message to the socket.
    async fn write_frame(&self, id: u32, flags: u8, body: &[u8]) -> AgentClientResult<()> {
        self.write_frame_owned(id, flags, body.to_vec()).await
    }

    /// Write a single framed message to the socket, taking ownership of the body.
    async fn write_frame_owned(&self, id: u32, flags: u8, body: Vec<u8>) -> AgentClientResult<()> {
        self.write_frame_and_commit(id, flags, body, || {}).await
    }

    async fn write_frame_and_commit(
        &self,
        id: u32,
        flags: u8,
        body: Vec<u8>,
        commit: impl FnOnce(),
    ) -> AgentClientResult<()> {
        let raw = RawFrame { id, flags, body };
        if (4 + FRAME_HEADER_SIZE + raw.body.len()) > MAX_EXEC_CONTROL_BYTES
            && codec::peek_message_type(&raw.body).is_some_and(MessageType::is_exec_control)
        {
            return Err(AgentClientError::InvalidPacket(
                "execution control message exceeds 4 KiB".into(),
            ));
        }

        let progress = is_progress_control(&raw);
        let (ack, written) = oneshot::channel();
        let sender = if progress {
            &self.controls
        } else {
            &self.writer
        };
        let slot = sender
            .reserve()
            .await
            .map_err(|_| AgentClientError::Closed)?;
        commit();

        slot.send(WriterCommand {
            frame: WriterFrame::Control(raw),
            ack,
        });
        written.await.map_err(|_| AgentClientError::Closed)?
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(all(feature = "uds", unix))]
async fn connect_local_stream(
    sock_path: &Path,
    _deadline: Instant,
) -> AgentClientResult<UnixStream> {
    UnixStream::connect(sock_path)
        .await
        .map_err(|source| AgentClientError::Connect {
            path: sock_path.to_path_buf(),
            source,
        })
}

#[cfg(all(feature = "named-pipe", windows))]
async fn connect_local_stream(
    pipe_path: &Path,
    deadline: Instant,
) -> AgentClientResult<tokio::net::windows::named_pipe::NamedPipeClient> {
    loop {
        match ClientOptions::new().open(pipe_path) {
            Ok(stream) => return Ok(stream),
            Err(source)
                if is_retryable_named_pipe_connect_error(&source) && Instant::now() < deadline =>
            {
                tokio::time::sleep(WINDOWS_PIPE_CONNECT_RETRY).await;
            }
            Err(source) => {
                return Err(AgentClientError::Connect {
                    path: pipe_path.to_path_buf(),
                    source,
                });
            }
        }
    }
}

#[cfg(all(feature = "named-pipe", windows))]
fn is_retryable_named_pipe_connect_error(error: &std::io::Error) -> bool {
    const ERROR_PIPE_BUSY: i32 = 231;

    error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(ERROR_PIPE_BUSY)
}

#[cfg(feature = "stream")]
async fn finish_connection<R, W>(
    reader: R,
    writer: W,
    handshake: AgentHandshake,
    #[cfg(all(feature = "uds", unix))] local: Option<LocalShmClient>,
) -> AgentClientResult<AgentClient>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    #[cfg(all(feature = "uds", unix))]
    let local_shm = local.is_some();
    #[cfg(not(all(feature = "uds", unix)))]
    let local_shm = false;
    tracing::info!(
        id_min = handshake.id_min,
        id_max = handshake.id_max,
        protocol = ?handshake.protocol,
        ready_bytes = handshake.ready_body.len(),
        boot_time_ns = handshake.ready.boot_time_ns,
        local_shm,
        "agent client: connected to relay"
    );
    if handshake.protocol == AgentProtocol::LegacyV1 {
        // TODO(upgrade-0.6): Remove in 0.6.x or later once live-sandbox
        // compatibility for versions before 0.5 is no longer supported.
        tracing::warn!(
            "agent client: connected to a sandbox started before microsandbox 0.5; exec compatibility is temporary and filesystem/SFTP require stop/start"
        );
    }

    let pending: Arc<Mutex<HashMap<u32, CorrelationRoute>>> = Arc::new(Mutex::new(HashMap::new()));
    let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
    let (control_tx, control_rx) = mpsc::channel(16);

    #[cfg(all(feature = "uds", unix))]
    let (local_release_tx, local_release_rx) = mpsc::unbounded_channel();
    #[cfg(all(feature = "uds", unix))]
    let (connection_shutdown_tx, connection_shutdown_rx) = watch::channel(false);
    #[cfg(all(feature = "uds", unix))]
    let (local_inbound, local_outbound) = match local {
        Some(local) => (Some(local.inbound), Some(local.outbound)),
        None => (None, None),
    };
    #[cfg(all(feature = "uds", unix))]
    let reader_handle = tokio::spawn(reader_loop(
        reader,
        Arc::clone(&pending),
        local_inbound,
        local_outbound.clone(),
        local_release_tx,
        connection_shutdown_tx.clone(),
        connection_shutdown_rx.clone(),
    ));
    #[cfg(not(all(feature = "uds", unix)))]
    let reader_handle = tokio::spawn(reader_loop(reader, Arc::clone(&pending)));
    #[cfg(all(feature = "uds", unix))]
    let writer_handle = tokio::spawn(stream_writer_loop(
        writer,
        writer_rx,
        control_rx,
        local_release_rx,
        local_outbound.clone(),
        connection_shutdown_tx,
        connection_shutdown_rx,
    ));
    #[cfg(not(all(feature = "uds", unix)))]
    let writer_handle = tokio::spawn(stream_writer_loop(writer, writer_rx, control_rx));

    Ok(AgentClient {
        exec_controller: None,
        writer: writer_tx,
        controls: control_tx,
        next_id: AtomicU32::new(first_request_id(handshake.id_min)),
        id_min: handshake.id_min,
        id_max: handshake.id_max,
        protocol: handshake.protocol,
        negotiated_version: handshake.negotiated_version,
        pending,
        reader_handle,
        writer_handle,
        ready_body: handshake.ready_body,
        ready: handshake.ready,
        #[cfg(all(feature = "uds", unix))]
        local_outbound,
    })
}

#[cfg(feature = "stream")]
async fn perform_handshake<R>(
    reader: &mut R,
    deadline: Instant,
) -> AgentClientResult<AgentHandshake>
where
    R: HandshakeReader + ?Sized,
{
    // Current handshake:
    // [id_min: u32 BE][id_max: u32 BE][ready_frame_bytes...]
    //
    // Legacy pre-0.5 handshake:
    // [id_offset: u32 BE][ready_frame_bytes...]
    //
    // Reading 8 bytes up-front lets us distinguish the two forms. For legacy
    // relays, the second word is the ready-frame length prefix.
    let mut range_buf = [0u8; 8];
    tokio::time::timeout_at(deadline, reader.read_exact_handshake(&mut range_buf))
        .await
        .map_err(|_| {
            AgentClientError::Handshake("read id range: timed out before relay sent bytes".into())
        })??;
    let id_start_or_offset = u32::from_be_bytes(range_buf[0..4].try_into().unwrap());
    let id_max_or_frame_len = u32::from_be_bytes(range_buf[4..8].try_into().unwrap());

    let legacy_handshake =
        looks_like_legacy_relay_handshake(id_start_or_offset, id_max_or_frame_len);
    let (id_min, id_max, ready_frame, protocol) = if legacy_handshake {
        let id_offset = id_start_or_offset;
        let ready_frame =
            read_raw_frame_after_len_prefix(reader, range_buf[4..8].try_into().unwrap(), deadline)
                .await?;
        (
            id_offset.saturating_add(1),
            id_offset.saturating_add(LEGACY_RELAY_ID_RANGE_STEP),
            ready_frame,
            AgentProtocol::LegacyV1,
        )
    } else if id_start_or_offset >= id_max_or_frame_len {
        return Err(AgentClientError::Handshake(format!(
            "invalid relay id range: start={id_start_or_offset}, end={id_max_or_frame_len}"
        )));
    } else {
        let ready_frame = tokio::time::timeout_at(deadline, reader.read_frame_handshake())
            .await
            .map_err(|_| {
                AgentClientError::Handshake(
                    "read ready frame: timed out before relay sent frame".into(),
                )
            })?
            .map_err(|e| AgentClientError::Handshake(format!("read ready frame: {e}")))?;
        (
            id_start_or_offset,
            id_max_or_frame_len,
            ready_frame,
            AgentProtocol::Current,
        )
    };
    ensure_usable_id_range(id_min, id_max)?;

    let ready_msg = codec::raw_frame_to_message(ready_frame.clone())
        .map_err(|e| AgentClientError::Handshake(format!("decode ready frame: {e}")))?;
    if ready_msg.t != MessageType::Ready {
        return Err(AgentClientError::Handshake(format!(
            "expected core.ready frame, got {}",
            ready_msg.t.as_str()
        )));
    }
    let ready: Ready = ready_msg
        .payload()
        .map_err(|e| AgentClientError::Handshake(format!("decode ready payload: {e}")))?;

    // The negotiated capability generation is the lower of what we speak and
    // what the sandbox echoed in its ready frame (`ready_msg.v`). For the
    // load-bearing case — a newer host meeting an older runtime — this is the
    // runtime's generation, so the send gate withholds features it can't
    // handle. The codec generation (`protocol`) is negotiated separately.
    let negotiated_version = protocol.version().min(ready_msg.v);

    Ok(AgentHandshake {
        id_min,
        id_max,
        protocol,
        negotiated_version,
        ready_body: ready_frame.body,
        ready,
    })
}

fn first_request_id(id_min: u32) -> u32 {
    id_min.max(1)
}

#[cfg(feature = "stream")]
fn ensure_usable_id_range(id_min: u32, id_max: u32) -> AgentClientResult<()> {
    if usable_id_count(id_min, id_max) == 0 {
        return Err(AgentClientError::Handshake(format!(
            "relay id range contains no usable nonzero ids: start={id_min}, end={id_max}"
        )));
    }
    Ok(())
}

fn usable_id_count(id_min: u32, id_max: u32) -> u32 {
    id_max.saturating_sub(first_request_id(id_min))
}

#[cfg(feature = "stream")]
fn looks_like_legacy_relay_handshake(id_min: u32, id_max: u32) -> bool {
    // TODO(upgrade-0.6): Remove in 0.6.x or later once pre-0.5 relay
    // handshakes are no longer accepted.
    // In the legacy relay handshake, the first 4 bytes are the id offset and
    // the next 4 bytes are already the ready-frame length prefix. In the v2
    // handshake, the second word is the exclusive upper id bound, which is far
    // larger than any valid frame length. Tiny current ranges are possible in
    // tests, so prefer the current interpretation when the range is otherwise
    // valid and starts at a nonzero id.
    id_max >= FRAME_HEADER_SIZE as u32
        && id_max <= MAX_FRAME_SIZE
        && (id_min == 0 || id_min >= id_max)
}

#[cfg(feature = "stream")]
async fn read_raw_frame_after_len_prefix<R>(
    reader: &mut R,
    len_buf: [u8; 4],
    deadline: Instant,
) -> AgentClientResult<RawFrame>
where
    R: HandshakeReader + ?Sized,
{
    let frame_len = u32::from_be_bytes(len_buf);
    if frame_len > MAX_FRAME_SIZE {
        return Err(AgentClientError::Handshake(format!(
            "legacy ready frame too large: {frame_len} bytes (max {MAX_FRAME_SIZE})"
        )));
    }
    if frame_len < FRAME_HEADER_SIZE as u32 {
        return Err(AgentClientError::Handshake(format!(
            "legacy ready frame too short: {frame_len} bytes"
        )));
    }

    let mut data = vec![0u8; frame_len as usize];
    tokio::time::timeout_at(deadline, reader.read_exact_handshake(&mut data))
        .await
        .map_err(|_| {
            AgentClientError::Handshake(
                "read legacy ready frame: timed out before relay sent frame".into(),
            )
        })?
        .map_err(|e| AgentClientError::Handshake(format!("read legacy ready frame: {e}")))?;

    let id = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let flags = data[4];
    let body = data[FRAME_HEADER_SIZE..].to_vec();

    Ok(RawFrame { id, flags, body })
}

#[cfg(feature = "stream")]
impl<R> HandshakeReader for R
where
    R: tokio::io::AsyncRead + Unpin + Send,
{
    fn read_exact_handshake<'a>(
        &'a mut self,
        out: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = AgentClientResult<()>> + Send + 'a>> {
        Box::pin(async move {
            tokio::io::AsyncReadExt::read_exact(self, out)
                .await
                .map(|_| ())
                .map_err(|e| AgentClientError::Handshake(e.to_string()))
        })
    }

    fn read_frame_handshake<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = AgentClientResult<RawFrame>> + Send + 'a>> {
        Box::pin(async move {
            codec::read_raw_frame(self)
                .await
                .map_err(AgentClientError::Protocol)
        })
    }
}

#[cfg(all(feature = "stream", feature = "uds", unix))]
async fn stream_writer_loop<W>(
    mut writer: W,
    mut rx: mpsc::Receiver<WriterCommand>,
    mut control_rx: mpsc::Receiver<WriterCommand>,
    mut local_release_rx: mpsc::UnboundedReceiver<LocalBulkRelease>,
    local_outbound: Option<SharedArenaProducer>,
    connection_shutdown_tx: watch::Sender<bool>,
    mut connection_shutdown_rx: watch::Receiver<bool>,
) where
    W: tokio::io::AsyncWrite + Unpin,
{
    loop {
        tokio::select! {
            biased;
            changed = connection_shutdown_rx.changed() => {
                if changed.is_err() || *connection_shutdown_rx.borrow() {
                    break;
                }
            }
            release = local_release_rx.recv() => {
                // The reader owns every release sender. Its exit therefore closes this channel;
                // continuing here would create a permanently-ready branch and busy-spin.
                let Some(release) = release else { break; };
                let result = async {
                    let wire = encode_local_bulk_release(release)
                        .map_err(|error| AgentClientError::LocalTransport(error.to_string()))?;
                    tokio::io::AsyncWriteExt::write_all(&mut writer, &wire).await?;
                    tokio::io::AsyncWriteExt::flush(&mut writer).await?;
                    AgentClientResult::Ok(())
                }.await;
                if let Err(error) = result {
                    tracing::debug!("agent client: local release writer error: {error}");
                    break;
                }
            }
            command = next_writer_command(&mut rx, &mut control_rx) => {
                let Some(mut command) = command else { break; };
                let result = write_writer_command(&mut writer, &mut command).await;
                if let Err(error) = result {
                    tracing::debug!("agent client: stream writer error: {error}");
                    let _ = command.ack.send(Err(error));
                    break;
                }
                let _ = command.ack.send(Ok(()));
            }
        }
    }

    if let Some(producer) = local_outbound.as_ref() {
        producer.close();
    }
    let _ = connection_shutdown_tx.send(true);
}

#[cfg(all(feature = "stream", not(all(feature = "uds", unix))))]
async fn stream_writer_loop<W>(
    mut writer: W,
    mut rx: mpsc::Receiver<WriterCommand>,
    mut control_rx: mpsc::Receiver<WriterCommand>,
) where
    W: tokio::io::AsyncWrite + Unpin,
{
    while let Some(mut command) = next_writer_command(&mut rx, &mut control_rx).await {
        let result = write_writer_command(&mut writer, &mut command).await;
        if let Err(error) = result {
            tracing::debug!("agent client: stream writer error: {error}");
            let _ = command.ack.send(Err(error));
            break;
        }
        let _ = command.ack.send(Ok(()));
    }
}

// Randomized selection gives both lanes opportunities between writes. Data producers reserve
// downstream capacity before entering this queue, so a blocked input window cannot hold it up.
#[cfg(feature = "stream")]
async fn next_writer_command(
    data: &mut mpsc::Receiver<WriterCommand>,
    controls: &mut mpsc::Receiver<WriterCommand>,
) -> Option<WriterCommand> {
    tokio::select! {
        command = data.recv() => match command { Some(command) => Some(command), None => controls.recv().await },
        command = controls.recv() => match command { Some(command) => Some(command), None => data.recv().await },
    }
}

#[cfg(feature = "stream")]
async fn write_writer_command<W>(
    writer: &mut W,
    command: &mut WriterCommand,
) -> AgentClientResult<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    match &mut command.frame {
        WriterFrame::Control(frame) => codec::write_raw_frame(writer, frame).await?,
        WriterFrame::Bulk(record) => codec::write_bulk_record(writer, record).await?,
        #[cfg(all(feature = "uds", unix))]
        WriterFrame::LocalBulk(prepared) => {
            let wire = encode_local_bulk_ref(prepared.descriptor())
                .map_err(|error| AgentClientError::LocalTransport(error.to_string()))?;
            tokio::io::AsyncWriteExt::write_all(writer, &wire).await?;
            tokio::io::AsyncWriteExt::flush(writer).await?;
            prepared.commit();
        }
    }
    Ok(())
}

/// Background task that reads frames from the relay and dispatches them to
/// pending channels by correlation ID. Operates on raw frames — no CBOR.
#[cfg(all(feature = "stream", feature = "uds", unix))]
async fn reader_loop<R>(
    mut reader: R,
    pending: Arc<Mutex<HashMap<u32, CorrelationRoute>>>,
    local_inbound: Option<SharedArenaConsumer>,
    local_outbound: Option<SharedArenaProducer>,
    local_release_tx: mpsc::UnboundedSender<LocalBulkRelease>,
    connection_shutdown_tx: watch::Sender<bool>,
    mut connection_shutdown_rx: watch::Receiver<bool>,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    loop {
        let frame = match tokio::select! {
            changed = connection_shutdown_rx.changed() => {
                if changed.is_err() || *connection_shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            frame = codec::read_raw_frame(&mut reader) => frame,
        } {
            Ok(frame) => frame,
            Err(e) => {
                tracing::debug!("agent client: reader EOF or error: {e}");
                break;
            }
        };
        if frame.id == 0 && frame.flags == 0 {
            let local = match decode_local_body(&frame.body) {
                Ok(local) => local,
                Err(error) => {
                    tracing::debug!("agent client: malformed local frame: {error}");
                    break;
                }
            };
            match local {
                LocalShmFrame::BulkRef(descriptor) => {
                    let Some(consumer) = local_inbound.as_ref() else {
                        tracing::debug!(
                            "agent client: local bulk reference without negotiated arena"
                        );
                        break;
                    };
                    let record = match consumer.receive(descriptor, local_release_tx.clone()) {
                        Ok(record) => record,
                        Err(error) => {
                            tracing::debug!("agent client: rejected local bulk reference: {error}");
                            break;
                        }
                    };
                    dispatch_frame(InboundFrame::Bulk(record), &pending).await;
                }
                LocalShmFrame::BulkRelease(release) => {
                    let Some(producer) = local_outbound.as_ref() else {
                        tracing::debug!("agent client: local release without negotiated arena");
                        break;
                    };
                    if let Err(error) = producer.release(release) {
                        tracing::debug!("agent client: rejected local bulk release: {error}");
                        break;
                    }
                }
                LocalShmFrame::UpgradeRequest => {
                    tracing::debug!("agent client: relay sent an invalid upgrade request");
                    break;
                }
            }
            continue;
        }

        dispatch_frame(InboundFrame::Raw(frame), &pending).await;
    }

    if let Some(producer) = local_outbound.as_ref() {
        producer.close();
    }
    let _ = connection_shutdown_tx.send(true);

    // Reader exited — drop all senders so outstanding receivers wake up.
    let mut map = pending.lock().await;
    map.clear();
}

#[cfg(all(feature = "stream", not(all(feature = "uds", unix))))]
async fn reader_loop<R>(mut reader: R, pending: Arc<Mutex<HashMap<u32, CorrelationRoute>>>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    loop {
        let frame = match codec::read_raw_frame(&mut reader).await {
            Ok(frame) => frame,
            Err(error) => {
                tracing::debug!("agent client: reader EOF or error: {error}");
                break;
            }
        };
        dispatch_frame(InboundFrame::Raw(frame), &pending).await;
    }

    pending.lock().await.clear();
}

#[cfg(feature = "stream")]
async fn dispatch_frame(frame: InboundFrame, pending: &Arc<Mutex<HashMap<u32, CorrelationRoute>>>) {
    let id = frame.id();
    let flags = frame.flags();
    let is_terminal = (flags & FLAG_TERMINAL) != 0;

    let tx = {
        let mut map = pending.lock().await;
        let Some(route) = map.get(&id) else {
            tracing::trace!("agent client: no pending handler for id={id}");
            return;
        };
        if route.state == CorrelationState::Cancelling && flags == FLAG_BULK {
            return;
        }
        let tx = route.tx.clone();
        if is_terminal {
            map.remove(&id);
        }
        tx
    };

    if tx.send(frame).await.is_err() {
        pending.lock().await.remove(&id);
    }
}

/// Translate a stream of raw frames into typed messages.
async fn decode_stream_task(mut raw_rx: mpsc::Receiver<InboundFrame>, tx: mpsc::Sender<Message>) {
    while let Some(frame) = raw_rx.recv().await {
        #[cfg(all(feature = "uds", unix))]
        let frame = match frame {
            InboundFrame::Raw(frame) => frame,
            InboundFrame::Bulk(_) => {
                tracing::warn!("agent client: raw bulk record reached a control-only stream");
                break;
            }
        };
        #[cfg(not(all(feature = "uds", unix)))]
        let InboundFrame::Raw(frame) = frame;
        if frame.flags & FLAG_BULK != 0 {
            tracing::warn!("agent client: raw bulk record reached a control-only stream");
            break;
        }
        match codec::raw_frame_to_message(frame) {
            Ok(msg) => {
                if tx.send(msg).await.is_err() {
                    break;
                }
            }
            Err(e) => {
                tracing::warn!("agent client: failed to decode frame in stream: {e}");
                // Continue — single malformed frame shouldn't kill the stream.
            }
        }
    }
}

/// Translates raw relay frames into generation-aware control or bulk items.
async fn decode_frame_stream_task(
    mut raw_rx: mpsc::Receiver<InboundFrame>,
    tx: mpsc::Sender<AgentFrame>,
) {
    while let Some(frame) = raw_rx.recv().await {
        let decoded = match frame {
            #[cfg(all(feature = "uds", unix))]
            InboundFrame::Bulk(record) => Ok(AgentFrame::Bulk(record)),
            InboundFrame::Raw(frame) if frame.flags & FLAG_BULK != 0 => {
                codec::raw_frame_to_bulk(frame, MAX_BULK_RECORD_PAYLOAD).map(AgentFrame::Bulk)
            }
            InboundFrame::Raw(frame) => codec::raw_frame_to_message(frame).map(AgentFrame::Control),
        };

        match decoded {
            Ok(frame) => {
                if tx.send(frame).await.is_err() {
                    break;
                }
            }
            Err(error) => {
                tracing::warn!("agent client: failed to decode frame in bulk stream: {error}");
                break;
            }
        }
    }
}

async fn materialize_raw_stream_task(
    mut inbound_rx: mpsc::Receiver<InboundFrame>,
    tx: mpsc::Sender<RawFrame>,
) {
    while let Some(frame) = inbound_rx.recv().await {
        let Ok(frame) = frame.into_raw_frame() else {
            break;
        };
        if tx.send(frame).await.is_err() {
            break;
        }
    }
}

/// Encode a typed payload to a CBOR `Message` body.
fn encode_message_body<T: Serialize>(
    version: u8,
    t: MessageType,
    payload: &T,
) -> AgentClientResult<Vec<u8>> {
    let mut msg = Message::with_payload(t, 0, payload)?;
    msg.v = version;
    let mut body = Vec::new();
    ciborium::into_writer(&msg, &mut body).map_err(microsandbox_protocol::ProtocolError::from)?;
    Ok(body)
}

fn is_progress_control(frame: &RawFrame) -> bool {
    if frame.flags != 0 {
        return false;
    }
    // Local arena upgrade/release records are already bounded by arena ownership. References
    // remain ordinary traffic, ordered with inline bulk records.
    if frame.id == 0 && frame.body.starts_with(b"MSBS") {
        return matches!(frame.body.get(5), Some(1 | 3));
    }
    if 4 + FRAME_HEADER_SIZE + frame.body.len() > MAX_EXEC_CONTROL_BYTES {
        return false;
    }
    let Ok(message) = ciborium::from_reader::<Message, _>(&frame.body[..]) else {
        return false;
    };

    match message.t {
        MessageType::ExecOutputAck | MessageType::ExecSignal | MessageType::ExecResize => true,
        // Only TCP return credit may overtake same-correlation input. Filesystem credit
        // must stay ordered with cancellation and other filesystem traffic.
        MessageType::BulkCredit => message.payload::<BulkCredit>().is_ok_and(|credit| {
            credit.kind == BulkKind::Tcp && credit.flow == BulkFlow::GuestToHost
        }),
        _ => false,
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for AgentClient {
    fn drop(&mut self) {
        self.reader_handle.abort();
        self.writer_handle.abort();
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(all(feature = "uds", unix))]
    use crate::local_shm::{LocalShmServer, send_local_shm_upgrade};
    #[cfg(all(feature = "uds", unix))]
    use bytes::Bytes;
    #[cfg(all(feature = "uds", unix))]
    use microsandbox_protocol::core::Ready;
    #[cfg(all(feature = "uds", unix))]
    use microsandbox_protocol::exec::ExecRequest;
    #[cfg(all(feature = "uds", unix))]
    use microsandbox_protocol::message::PROTOCOL_VERSION;
    #[cfg(all(feature = "uds", unix))]
    use tokio::io::AsyncWriteExt;
    #[cfg(all(feature = "uds", unix))]
    use tokio::net::UnixListener;
    #[cfg(all(feature = "uds", unix))]
    use tokio::sync::oneshot;

    use super::*;

    #[cfg(all(feature = "uds", unix))]
    #[tokio::test]
    async fn connect_decodes_ready_payload() {
        let temp = tempfile::tempdir().unwrap();
        let sock_path = temp.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let ready = Ready {
            boot_time_ns: 11,
            init_time_ns: 22,
            ready_time_ns: 33,
            agent_version: "9.9.9".to_string(),
            ..Default::default()
        };
        let ready_msg = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(&1u32.to_be_bytes()).await.unwrap();
            socket.write_all(&8u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut socket, &ready_msg).await.unwrap();
        });

        let client =
            AgentClient::connect_with_deadline(&sock_path, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();

        assert_eq!(client.protocol(), AgentProtocol::Current);
        // Both peers speak the current generation, so that is what is negotiated.
        assert_eq!(client.negotiated_version(), PROTOCOL_VERSION);
        assert!(client.supports(MessageType::FsRequest));
        // The runtime's self-reported version round-trips from the ready frame.
        assert_eq!(client.agent_version(), "9.9.9");
        let decoded = client.ready().unwrap();
        assert_eq!(decoded.boot_time_ns, ready.boot_time_ns);
        assert_eq!(decoded.init_time_ns, ready.init_time_ns);
        assert_eq!(decoded.ready_time_ns, ready.ready_time_ns);

        let raw_msg: Message = ciborium::from_reader(client.ready_bytes()).unwrap();
        assert_eq!(raw_msg.t, MessageType::Ready);
    }

    #[cfg(all(feature = "uds", unix))]
    #[tokio::test]
    async fn connect_selects_shared_arena_and_sends_bulk_by_reference() {
        let temp = tempfile::tempdir().unwrap();
        let sock_path = temp.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let ready = Ready {
            local_transport: Some(
                microsandbox_protocol::transport::LocalTransportReady::shared_arena_v1(),
            ),
            ..Default::default()
        };
        let ready_msg = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();
        let expected = Bytes::from_static(b"shared payload, socket descriptor");
        let expected_server = expected.clone();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(&1u32.to_be_bytes()).await.unwrap();
            socket.write_all(&1024u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut socket, &ready_msg).await.unwrap();

            let upgrade = codec::read_raw_frame(&mut socket).await.unwrap();
            assert_eq!(upgrade.id, 0);
            assert_eq!(upgrade.flags, 0);
            assert_eq!(
                decode_local_body(&upgrade.body).unwrap(),
                LocalShmFrame::UpgradeRequest
            );
            let arenas = LocalShmServer::create().unwrap();
            send_local_shm_upgrade(&socket, Some(arenas.client_fds()))
                .await
                .unwrap();

            let descriptor = codec::read_raw_frame(&mut socket).await.unwrap();
            let LocalShmFrame::BulkRef(descriptor) = decode_local_body(&descriptor.body).unwrap()
            else {
                panic!("client sent bulk bytes in-band after selecting the shared arena");
            };
            let (release_tx, _release_rx) = mpsc::unbounded_channel();
            let record = arenas.inbound.receive(descriptor, release_tx).unwrap();
            assert_eq!(record.payload, expected_server);
        });

        let client =
            AgentClient::connect_with_deadline(&sock_path, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();
        client
            .send_bulk(BulkRecord {
                id: 1,
                kind: microsandbox_protocol::bulk::BulkKind::Filesystem,
                flow: microsandbox_protocol::bulk::BulkFlow::HostToGuest,
                offset: 0,
                payload: expected,
            })
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[cfg(all(feature = "uds", unix))]
    #[tokio::test]
    async fn in_band_connection_ignores_shared_arena_offer() {
        use microsandbox_protocol::control::{ControlHello, ControlWelcome};
        use microsandbox_protocol::exec::ExecSignal;
        use microsandbox_protocol::exec_control::{
            EXEC_CONTROL_REQUEST, EXEC_CONTROL_RESPONSE, ExecControlAdvertisement,
            ExecControlReady, ExecControlRequest, ExecControlResponse,
        };
        use microsandbox_protocol::transport::LocalTransportReady;
        use microsandbox_protocol::wire::Envelope;

        let temp = tempfile::tempdir().unwrap();
        let sock_path = temp.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let control_path = temp.path().join("control.sock");
        let control_listener = UnixListener::bind(&control_path).unwrap();

        let ready = Ready {
            local_transport: Some(LocalTransportReady::shared_arena_v1()),
            ..Default::default()
        };
        let capability = ExecControlReady {
            version: 1,
            endpoint: control_path.to_string_lossy().into_owned(),
            connection: [17; 16],
        };
        let advertisement = ExecControlAdvertisement {
            ready: &ready,
            exec_control: &capability,
        };
        let ready_msg = Message::with_payload(MessageType::Ready, 0, &advertisement).unwrap();

        let expected = Bytes::from_static(b"socket payload");
        let expected_server = expected.clone();

        let control_server = tokio::spawn(async move {
            let (mut socket, _) = control_listener.accept().await.unwrap();

            let hello_frame = codec::read_raw_frame(&mut socket).await.unwrap();
            let hello = Envelope::decode(&hello_frame.body)
                .unwrap()
                .payload::<ControlHello>()
                .unwrap();
            let welcome = ControlWelcome::negotiate(&hello, 8).unwrap();
            let frame = Envelope::new(1, "control.welcome", &welcome)
                .unwrap()
                .frame(0, 1)
                .unwrap();
            codec::write_raw_frame(&mut socket, &frame).await.unwrap();

            let request_frame = codec::read_raw_frame(&mut socket).await.unwrap();
            let request = Envelope::decode(&request_frame.body).unwrap();
            assert_eq!(request.t, EXEC_CONTROL_REQUEST);

            let request = request.payload::<ExecControlRequest>().unwrap();
            assert_eq!((request.id, request.signal), (91, 15));
            assert_eq!(request.connection, [17; 16]);

            let response = Envelope::new(
                welcome.generation,
                EXEC_CONTROL_RESPONSE,
                &ExecControlResponse::delivered(),
            )
            .unwrap()
            .frame(request_frame.id, 1)
            .unwrap();
            codec::write_raw_frame(&mut socket, &response)
                .await
                .unwrap();
        });

        let (stop_tx, stop_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(&1u32.to_be_bytes()).await.unwrap();
            socket.write_all(&1024u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut socket, &ready_msg).await.unwrap();

            // An upgrade request here would violate the caller's transport choice.
            let frame = codec::read_raw_frame(&mut socket).await.unwrap();
            assert_eq!(frame.id, 1);
            assert_eq!(frame.flags, FLAG_BULK);
            assert_eq!(&frame.body[12..], expected_server.as_ref());

            let _ = stop_rx.await;
        });

        let client = AgentClient::connect_in_band_with_deadline(
            &sock_path,
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();

        client
            .send_bulk(BulkRecord {
                id: 1,
                kind: BulkKind::Filesystem,
                flow: BulkFlow::HostToGuest,
                offset: 0,
                payload: expected,
            })
            .await
            .unwrap();

        tokio::time::timeout(
            Duration::from_secs(2),
            client.send(91, MessageType::ExecSignal, &ExecSignal { signal: 15 }),
        )
        .await
        .unwrap()
        .unwrap();

        tokio::time::timeout(Duration::from_secs(1), control_server)
            .await
            .unwrap()
            .unwrap();

        stop_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(all(feature = "named-pipe", windows))]
    #[tokio::test]
    async fn connect_decodes_ready_payload_from_named_pipe() {
        use microsandbox_protocol::core::Ready;
        use microsandbox_protocol::message::PROTOCOL_VERSION;
        use tokio::io::AsyncWriteExt;
        use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

        let pipe_path = unique_named_pipe("ready");
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .pipe_mode(PipeMode::Byte)
            .create(&pipe_path)
            .unwrap();
        let ready = Ready {
            boot_time_ns: 11,
            init_time_ns: 22,
            ready_time_ns: 33,
            agent_version: "named-pipe-test".to_string(),
            ..Default::default()
        };
        let ready_msg = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();

        tokio::spawn(async move {
            let mut server = server;
            server.connect().await.unwrap();
            server.write_all(&1u32.to_be_bytes()).await.unwrap();
            server.write_all(&8u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut server, &ready_msg).await.unwrap();
        });

        let client = AgentClient::connect_with_deadline(
            std::path::Path::new(&pipe_path),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();

        assert_eq!(client.protocol(), AgentProtocol::Current);
        assert_eq!(client.negotiated_version(), PROTOCOL_VERSION);
        assert_eq!(client.agent_version(), "named-pipe-test");
        let decoded = client.ready().unwrap();
        assert_eq!(decoded.boot_time_ns, ready.boot_time_ns);
        assert_eq!(decoded.init_time_ns, ready.init_time_ns);
        assert_eq!(decoded.ready_time_ns, ready.ready_time_ns);
    }

    #[cfg(all(feature = "uds", unix))]
    #[tokio::test]
    async fn connect_negotiates_down_to_older_guest_generation() {
        let temp = tempfile::tempdir().unwrap();
        let sock_path = temp.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let ready = Ready {
            boot_time_ns: 1,
            init_time_ns: 2,
            ready_time_ns: 3,
            ..Default::default()
        };
        // A current-codec guest that advertises an older capability generation in
        // its ready frame (a runtime one generation behind this host).
        let mut ready_msg = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();
        ready_msg.v = 1;

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(&1u32.to_be_bytes()).await.unwrap();
            socket
                .write_all(&microsandbox_protocol::AGENT_RELAY_ID_RANGE_STEP.to_be_bytes())
                .await
                .unwrap();
            codec::write_message(&mut socket, &ready_msg).await.unwrap();
        });

        let client =
            AgentClient::connect_with_deadline(&sock_path, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();

        // Current codec, but the capability gate is pinned to the guest's older
        // generation: min(host PROTOCOL_VERSION, guest's advertised 1) == 1.
        assert_eq!(client.protocol(), AgentProtocol::Current);
        assert_eq!(client.negotiated_version(), 1);
        // Exec is in the baseline; filesystem is not, at generation 1.
        assert!(client.supports(MessageType::ExecRequest));
        assert!(!client.supports(MessageType::FsRequest));
    }

    #[cfg(all(feature = "uds", unix))]
    #[tokio::test]
    async fn connect_accepts_legacy_relay_handshake() {
        assert_accepts_legacy_relay_handshake(0).await;
        assert_accepts_legacy_relay_handshake(268_435_455).await;
    }

    #[cfg(all(feature = "uds", unix))]
    #[tokio::test]
    async fn legacy_relay_requests_use_v1_and_legacy_id_range() {
        let temp = tempfile::tempdir().unwrap();
        let sock_path = temp.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let ready = Ready {
            boot_time_ns: 11,
            init_time_ns: 22,
            ready_time_ns: 33,
            ..Default::default()
        };
        let ready_msg = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();
        let id_offset = 268_435_455u32;
        let (frame_tx, frame_rx) = oneshot::channel();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(&id_offset.to_be_bytes()).await.unwrap();
            codec::write_message(&mut socket, &ready_msg).await.unwrap();
            let frame = codec::read_raw_frame(&mut socket).await.unwrap();
            frame_tx.send(frame).unwrap();
        });

        let client =
            AgentClient::connect_with_deadline(&sock_path, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();
        let request = ExecRequest {
            cmd: "/bin/true".into(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };
        let (id, _rx) = client
            .stream(MessageType::ExecRequest, &request)
            .await
            .unwrap();

        let frame = frame_rx.await.unwrap();
        let message = codec::raw_frame_to_message(frame).unwrap();

        assert_eq!(id, id_offset + 1);
        assert_eq!(message.id, id_offset + 1);
        assert_eq!(message.v, LEGACY_PROTOCOL_VERSION);
        assert_eq!(message.t, MessageType::ExecRequest);
    }

    #[test]
    fn version_compat_across_generations() {
        use MessageType::{BulkAccepted, ExecRequest, FsRequest};
        // (message type, peer generation, expected allowed). Generation 1 is the
        // pre-0.5 legacy runtime (no filesystem); generation 2 introduced the
        // Fs* types; generation 7 added bootstrap without raw bulk; generation 8
        // introduced the raw-bulk control messages.
        let cases = [
            (ExecRequest, 1, true),
            (ExecRequest, 2, true),
            (ExecRequest, 3, true),
            (FsRequest, 1, false),
            (FsRequest, 2, true),
            (FsRequest, 3, true),
            (BulkAccepted, 7, false),
            (BulkAccepted, 8, true),
            (MessageType::WorkloadFreeze, 8, false),
            (MessageType::WorkloadThaw, 8, false),
            (MessageType::WorkloadFreeze, 9, true),
            (MessageType::WorkloadThaw, 9, true),
            (MessageType::FsReadFile, 11, false),
            (MessageType::FsWriteFile, 11, false),
            (MessageType::FsReadFile, 12, true),
            (MessageType::FsWriteFile, 12, true),
            (MessageType::ExecDefaultsUpdate, 12, false),
            (MessageType::ExecDefaultsUpdate, 13, true),
        ];
        for (t, generation, allowed) in cases {
            assert_eq!(
                AgentClient::ensure_version_compat_for(t, generation).is_ok(),
                allowed,
                "{t:?} at generation {generation}"
            );
        }
    }

    #[test]
    fn version_compat_rejection_is_typed() {
        // Filesystem on the legacy (generation 1) runtime is rejected before any
        // send, with the structured error whose message tells the user to restart.
        let err =
            AgentClient::ensure_version_compat_for(MessageType::FsRequest, LEGACY_PROTOCOL_VERSION)
                .unwrap_err();
        assert!(matches!(
            err,
            AgentClientError::UnsupportedOperation {
                needs: 2,
                peer: 1,
                ..
            }
        ));
    }

    #[cfg(all(feature = "uds", unix))]
    #[tokio::test]
    async fn connect_preserves_current_peer_protocol_version() {
        let temp = tempfile::tempdir().unwrap();
        let sock_path = temp.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let ready = Ready {
            boot_time_ns: 11,
            init_time_ns: 22,
            ready_time_ns: 33,
            ..Default::default()
        };
        let mut ready_msg = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();
        ready_msg.v = 2;

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(&1u32.to_be_bytes()).await.unwrap();
            socket
                .write_all(&microsandbox_protocol::AGENT_RELAY_ID_RANGE_STEP.to_be_bytes())
                .await
                .unwrap();
            codec::write_message(&mut socket, &ready_msg).await.unwrap();
        });

        let client =
            AgentClient::connect_with_deadline(&sock_path, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();

        assert_eq!(client.protocol(), AgentProtocol::Current);
        // The runtime reported generation 2, so that is the negotiated capability.
        assert_eq!(client.negotiated_version(), 2);
        // TCP forwarding (generation 4) is unavailable to a generation-2 runtime.
        assert!(!client.supports(MessageType::TcpConnect));
    }

    #[cfg(all(feature = "uds", unix))]
    async fn assert_accepts_legacy_relay_handshake(id_offset: u32) {
        let temp = tempfile::tempdir().unwrap();
        let sock_path = temp.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let ready = Ready {
            boot_time_ns: 11,
            init_time_ns: 22,
            ready_time_ns: 33,
            ..Default::default()
        };
        let ready_msg = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(&id_offset.to_be_bytes()).await.unwrap();
            codec::write_message(&mut socket, &ready_msg).await.unwrap();
        });

        let client =
            AgentClient::connect_with_deadline(&sock_path, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();

        assert_eq!(client.protocol(), AgentProtocol::LegacyV1);
        assert_eq!(client.negotiated_version(), LEGACY_PROTOCOL_VERSION);
        let decoded = client.ready().unwrap();
        assert_eq!(decoded.boot_time_ns, ready.boot_time_ns);
        assert_eq!(decoded.init_time_ns, ready.init_time_ns);
        assert_eq!(decoded.ready_time_ns, ready.ready_time_ns);
    }

    #[cfg(all(feature = "named-pipe", windows))]
    fn unique_named_pipe(name: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!(
            r"\\.\pipe\msb-agent-client-{name}-{}-{nanos}",
            std::process::id()
        )
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn connect_stream_handshakes_and_streams_exec() {
        use microsandbox_protocol::exec::{ExecExited, ExecRequest, ExecStdout};
        use tokio::io::AsyncWriteExt;

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let ready = Ready {
            boot_time_ns: 11,
            init_time_ns: 22,
            ready_time_ns: 33,
            agent_version: "stream-test".to_string(),
            ..Default::default()
        };
        let capability = microsandbox_protocol::exec_control::ExecControlReady {
            version: 1,
            endpoint: "/remote-host-only/control.sock".into(),
            connection: [0; 16],
        };
        let advertisement = microsandbox_protocol::exec_control::ExecControlAdvertisement {
            ready: &ready,
            exec_control: &capability,
        };
        let ready_msg = Message::with_payload(MessageType::Ready, 0, &advertisement).unwrap();

        tokio::spawn(async move {
            // Relay handshake: [id_min][id_max] then the core.ready frame.
            server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
            server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut server_io, &ready_msg)
                .await
                .unwrap();

            // One exec stream echoed back: stdout, then a terminal exited.
            let request = codec::read_raw_frame(&mut server_io).await.unwrap();
            let stdout = Message::with_payload(
                MessageType::ExecStdout,
                request.id,
                &ExecStdout {
                    data: b"hi".to_vec(),
                },
            )
            .unwrap();
            codec::write_message(&mut server_io, &stdout).await.unwrap();
            let exited =
                Message::with_payload(MessageType::ExecExited, request.id, &ExecExited { code: 0 })
                    .unwrap();
            codec::write_message(&mut server_io, &exited).await.unwrap();
        });

        let client = AgentClient::connect_stream_with_deadline(
            client_io,
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();

        assert_eq!(client.protocol(), AgentProtocol::Current);
        assert_eq!(client.agent_version(), "stream-test");
        // A remote peer's host path must never become a local dial target for a supplied stream.
        assert!(client.exec_controller.is_none());
        assert!(client.supports(MessageType::ExecRequest));

        let request = ExecRequest {
            cmd: "echo".into(),
            args: vec!["hi".into()],
            env: Vec::new(),
            cwd: None,
            user: None,
            tty: false,
            rows: 24,
            cols: 80,
            rlimits: Vec::new(),
        };
        let (_id, mut rx) = client
            .stream(MessageType::ExecRequest, &request)
            .await
            .unwrap();

        let first = rx.recv().await.unwrap();
        assert_eq!(first.t, MessageType::ExecStdout);
        let out: ExecStdout = first.payload().unwrap();
        assert_eq!(out.data, b"hi");

        let second = rx.recv().await.unwrap();
        assert_eq!(second.t, MessageType::ExecExited);
        let exit: ExecExited = second.payload().unwrap();
        assert_eq!(exit.code, 0);
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn correlation_ids_are_single_use_until_reconnect() {
        use microsandbox_protocol::core::{Ping, Pong};
        use tokio::io::AsyncWriteExt;

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let ready_msg = Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
        let server = tokio::spawn(async move {
            server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
            server_io.write_all(&3u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut server_io, &ready_msg)
                .await
                .unwrap();
            for expected_id in 1..3 {
                let request = codec::read_raw_frame(&mut server_io).await.unwrap();
                assert_eq!(request.id, expected_id);
                let response =
                    Message::with_payload(MessageType::Pong, request.id, &Pong {}).unwrap();
                codec::write_message(&mut server_io, &response)
                    .await
                    .unwrap();
            }
        });

        let client = AgentClient::connect_stream(client_io).await.unwrap();
        client.request(MessageType::Ping, &Ping {}).await.unwrap();
        client.request(MessageType::Ping, &Ping {}).await.unwrap();
        assert!(matches!(
            client.request(MessageType::Ping, &Ping {}).await,
            Err(AgentClientError::IdRangeExhausted)
        ));
        server.await.unwrap();
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn connect_stream_carries_bidirectional_raw_bulk_records() {
        use microsandbox_protocol::bulk::{
            BULK_FLOW_MASK_GUEST_TO_HOST, BULK_FLOW_MASK_HOST_TO_GUEST, BulkAccepted, BulkFinish,
            BulkFlow, BulkKind, BulkOffer, DEFAULT_BULK_RECORD_PAYLOAD, DEFAULT_BULK_WINDOW,
        };
        use microsandbox_protocol::tcp::{TcpClosed, TcpConnect, TcpConnected};
        use tokio::io::AsyncWriteExt;

        let (client_io, mut server_io) = tokio::io::duplex(1024 * 1024);
        let ready = Ready {
            agent_version: "bulk-stream-test".to_string(),
            ..Default::default()
        };
        let ready_msg = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();

        let server = tokio::spawn(async move {
            server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
            server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut server_io, &ready_msg)
                .await
                .unwrap();

            let opening = codec::read_raw_frame(&mut server_io).await.unwrap();
            let opening_id = opening.id;
            let opening = codec::raw_frame_to_message(opening).unwrap();
            assert_eq!(opening.t, MessageType::TcpConnect);
            let connected =
                Message::with_payload(MessageType::TcpConnected, opening_id, &TcpConnected {})
                    .unwrap();
            codec::write_message(&mut server_io, &connected)
                .await
                .unwrap();
            let accepted = Message::with_payload(
                MessageType::BulkAccepted,
                opening_id,
                &BulkAccepted {
                    kind: BulkKind::Tcp,
                    flows: BULK_FLOW_MASK_HOST_TO_GUEST | BULK_FLOW_MASK_GUEST_TO_HOST,
                    format: 1,
                    max_record_payload: DEFAULT_BULK_RECORD_PAYLOAD,
                    host_to_guest_credit_limit: DEFAULT_BULK_WINDOW,
                    guest_to_host_credit_limit: DEFAULT_BULK_WINDOW,
                },
            )
            .unwrap();
            codec::write_message(&mut server_io, &accepted)
                .await
                .unwrap();

            let first = codec::read_raw_frame(&mut server_io).await.unwrap();
            let first = codec::raw_frame_to_bulk(first, DEFAULT_BULK_RECORD_PAYLOAD).unwrap();
            let second = codec::read_raw_frame(&mut server_io).await.unwrap();
            let second = codec::raw_frame_to_bulk(second, DEFAULT_BULK_RECORD_PAYLOAD).unwrap();
            assert_eq!(first.id, opening_id);
            assert_eq!(first.flow, BulkFlow::HostToGuest);
            assert_eq!(first.offset, 0);
            assert_eq!(first.payload.as_ref(), b"host-to-");
            assert_eq!(second.id, opening_id);
            assert_eq!(second.flow, BulkFlow::HostToGuest);
            assert_eq!(second.offset, 8);
            assert_eq!(second.payload.as_ref(), b"guest");

            codec::write_bulk_record(
                &mut server_io,
                &BulkRecord {
                    id: opening_id,
                    kind: BulkKind::Tcp,
                    flow: BulkFlow::GuestToHost,
                    offset: 0,
                    payload: b"guest-to-host".as_slice().into(),
                },
            )
            .await
            .unwrap();
            let finish = Message::with_payload(
                MessageType::BulkFinish,
                opening_id,
                &BulkFinish {
                    kind: BulkKind::Tcp,
                    flow: BulkFlow::GuestToHost,
                    final_offset: 13,
                },
            )
            .unwrap();
            codec::write_message(&mut server_io, &finish).await.unwrap();
            let closed =
                Message::with_payload(MessageType::TcpClosed, opening_id, &TcpClosed {}).unwrap();
            codec::write_message(&mut server_io, &closed).await.unwrap();
        });

        let client = AgentClient::connect_stream_with_deadline(
            client_io,
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
        let offer = BulkOffer::tcp();
        let (id, mut rx) = client
            .stream_frames(
                MessageType::TcpConnect,
                &TcpConnect {
                    host: "example.test".into(),
                    port: 80,
                    bulk: Some(offer),
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(rx.recv().await, Some(AgentFrame::Control(message)) if message.t == MessageType::TcpConnected)
        );
        assert!(
            matches!(rx.recv().await, Some(AgentFrame::Control(message)) if message.t == MessageType::BulkAccepted)
        );

        client
            .send_bulk(BulkRecord {
                id,
                kind: BulkKind::Tcp,
                flow: BulkFlow::HostToGuest,
                offset: 0,
                payload: b"host-to-".as_slice().into(),
            })
            .await
            .unwrap();
        client
            .send_bulk(BulkRecord {
                id,
                kind: BulkKind::Tcp,
                flow: BulkFlow::HostToGuest,
                offset: 8,
                payload: b"guest".as_slice().into(),
            })
            .await
            .unwrap();
        let Some(AgentFrame::Bulk(record)) = rx.recv().await else {
            panic!("expected raw bulk record");
        };
        assert_eq!(record.payload.as_ref(), b"guest-to-host");
        assert!(
            matches!(rx.recv().await, Some(AgentFrame::Control(message)) if message.t == MessageType::BulkFinish)
        );
        assert!(
            matches!(rx.recv().await, Some(AgentFrame::Control(message)) if message.t == MessageType::TcpClosed)
        );

        server.await.unwrap();
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn bulk_cancel_discards_late_raw_but_retains_terminal_route() {
        use microsandbox_protocol::bulk::{
            BULK_FLOW_MASK_GUEST_TO_HOST, BulkAccepted, BulkCancelReason, BulkFlow, BulkKind,
            BulkOffer, DEFAULT_BULK_RECORD_PAYLOAD, DEFAULT_BULK_WINDOW,
        };
        use microsandbox_protocol::tcp::{TcpClosed, TcpConnect, TcpConnected};
        use tokio::io::AsyncWriteExt;

        let (client_io, mut server_io) = tokio::io::duplex(1024 * 1024);
        let (late_sent, late_observed) = tokio::sync::oneshot::channel();
        let (send_terminal, terminal_allowed) = tokio::sync::oneshot::channel();
        let ready_msg = Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
        let server = tokio::spawn(async move {
            server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
            server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut server_io, &ready_msg)
                .await
                .unwrap();

            let opening = codec::read_raw_frame(&mut server_io).await.unwrap();
            let id = opening.id;
            let connected =
                Message::with_payload(MessageType::TcpConnected, id, &TcpConnected {}).unwrap();
            codec::write_message(&mut server_io, &connected)
                .await
                .unwrap();
            let accepted = Message::with_payload(
                MessageType::BulkAccepted,
                id,
                &BulkAccepted {
                    kind: BulkKind::Tcp,
                    flows: BULK_FLOW_MASK_GUEST_TO_HOST,
                    format: 1,
                    max_record_payload: DEFAULT_BULK_RECORD_PAYLOAD,
                    host_to_guest_credit_limit: 0,
                    guest_to_host_credit_limit: DEFAULT_BULK_WINDOW,
                },
            )
            .unwrap();
            codec::write_message(&mut server_io, &accepted)
                .await
                .unwrap();

            let cancel = codec::read_raw_frame(&mut server_io).await.unwrap();
            assert_eq!(cancel.id, id);
            assert_eq!(
                codec::raw_frame_to_message(cancel).unwrap().t,
                MessageType::BulkCancel
            );
            codec::write_bulk_record(
                &mut server_io,
                &BulkRecord {
                    id,
                    kind: BulkKind::Tcp,
                    flow: BulkFlow::GuestToHost,
                    offset: 0,
                    payload: b"late".as_slice().into(),
                },
            )
            .await
            .unwrap();
            let _ = late_sent.send(());
            let _ = terminal_allowed.await;
            let closed = Message::with_payload(MessageType::TcpClosed, id, &TcpClosed {}).unwrap();
            codec::write_message(&mut server_io, &closed).await.unwrap();
        });

        let client = AgentClient::connect_stream(client_io).await.unwrap();
        let (id, mut frames) = client
            .stream_frames(
                MessageType::TcpConnect,
                &TcpConnect {
                    host: "example.test".into(),
                    port: 80,
                    bulk: Some(BulkOffer::tcp()),
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(frames.recv().await, Some(AgentFrame::Control(message)) if message.t == MessageType::TcpConnected)
        );
        assert!(
            matches!(frames.recv().await, Some(AgentFrame::Control(message)) if message.t == MessageType::BulkAccepted)
        );

        client
            .cancel_bulk(
                id,
                &BulkCancel {
                    kind: BulkKind::Tcp,
                    reason: BulkCancelReason::CallerCancelled,
                    message: "test cancellation".into(),
                },
            )
            .await
            .unwrap();
        late_observed.await.unwrap();
        assert!(client.pending.lock().await.contains_key(&id));
        let _ = send_terminal.send(());
        assert!(
            matches!(frames.recv().await, Some(AgentFrame::Control(message)) if message.t == MessageType::TcpClosed)
        );
        assert!(!client.pending.lock().await.contains_key(&id));
        server.await.unwrap();
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn is_closed_reflects_peer_close_and_abort() {
        use tokio::io::AsyncWriteExt;

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let ready = Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
        let handshake = async {
            server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
            server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut server_io, &ready).await.unwrap();
            server_io
        };
        let (client, server_io) = tokio::join!(AgentClient::connect_stream(client_io), handshake);
        let client = client.unwrap();

        assert!(!client.is_closed());
        drop(server_io);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !client.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("closing peer should mark client closed");
        assert!(client.is_closed());

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let handshake = async {
            server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
            server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut server_io, &ready).await.unwrap();
            server_io
        };
        let (client, _server_io) = tokio::join!(AgentClient::connect_stream(client_io), handshake);
        let client = client.unwrap();

        assert!(!client.is_closed());
        client.abort().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !client.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("aborting client should mark client closed");
        assert!(client.is_closed());
    }

    #[cfg(feature = "stream")]
    #[tokio::test]
    async fn is_exhausted_tracks_remaining_correlation_ids() {
        use microsandbox_protocol::fs::{FsOp, FsRequest, FsResponse};
        use tokio::io::AsyncWriteExt;

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let ready = Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
        let server = tokio::spawn(async move {
            // Range [1, 2) provides exactly one usable correlation ID.
            server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
            server_io.write_all(&2u32.to_be_bytes()).await.unwrap();
            codec::write_message(&mut server_io, &ready).await.unwrap();

            let request = codec::read_message(&mut server_io).await.unwrap();
            let response = Message::with_payload(
                MessageType::FsResponse,
                request.id,
                &FsResponse {
                    ok: true,
                    error: None,
                    data: None,
                    error_kind: None,
                    errno: None,
                    errno_name: None,
                },
            )
            .unwrap();
            codec::write_message(&mut server_io, &response)
                .await
                .unwrap();
            server_io
        });

        let client = AgentClient::connect_stream(client_io).await.unwrap();
        assert!(!client.is_exhausted());

        let req = FsRequest {
            op: FsOp::Stat {
                path: "/tmp".into(),
                follow_symlink: true,
            },
            bulk: None,
        };
        client.request(MessageType::FsRequest, &req).await.unwrap();

        assert!(client.is_exhausted());
        let err = client
            .request(MessageType::FsRequest, &req)
            .await
            .unwrap_err();
        assert!(matches!(err, AgentClientError::IdRangeExhausted));
        let _server_io = server.await.unwrap();
    }
}
