//! In-process console port backend for agent communication.
//!
//! Replaces the socketpair-based agent channel with lock-free ring buffers,
//! following the same pattern as the smoltcp [`SharedState`] in the network
//! crate. Data flows via `memcpy` (no syscalls on the data path); signaling
//! uses a [`WakePipe`] (1-byte pipe write per batch).
//!
//! [`SharedState`]: microsandbox_network::shared::SharedState

#[cfg(windows)]
use std::ffi::OsString;
use std::io;
use std::mem;
use std::ops::Deref;
#[cfg(unix)]
use std::os::fd::RawFd;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(unix)]
use bytes::Buf;
use bytes::Bytes;
use crossbeam_queue::ArrayQueue;
use microsandbox_utils::wake_pipe::WakePipe;
#[cfg(unix)]
use msb_krun::ConsolePortBackend;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
#[cfg(windows)]
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::{self, JoinHandle};

use super::workload_control::WorkloadControl;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum bytes admitted in either console direction.
const DEFAULT_QUEUE_BYTE_CAPACITY: usize = 32 * 1024 * 1024;

/// Maximum number of fragments in a console direction.
const MAX_QUEUE_ENTRIES: usize = 8192;

/// Estimated fragment size used to derive an entry bound from a byte budget.
const QUEUE_ENTRY_GRANULE: usize = 4096;

/// Read buffer size used by out-of-process stream bridges (Unix sockets and Windows pipes).
const STREAM_BRIDGE_BUFFER_SIZE: usize = 64 * 1024;

/// Wake timeout for out-of-process stream bridges before re-checking ring state.
const STREAM_BRIDGE_WAIT_TIMEOUT: Duration = Duration::from_secs(60);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A lock-free fragment queue with an aggregate byte limit.
pub struct ByteQueue {
    entries: ArrayQueue<QueuedBytes>,
    queued_bytes: Arc<AtomicUsize>,
    high_water_bytes: AtomicUsize,
    full_events: AtomicU64,
    byte_capacity: usize,
}

/// One queue fragment whose charge follows unread bytes after it is popped.
pub struct QueuedBytes {
    bytes: Bytes,
    charge: ByteCharge,
}

/// Releases byte capacity incrementally as a consumer advances its fragment cursor.
struct ByteCharge {
    queued_bytes: Arc<AtomicUsize>,
    remaining: usize,
}

/// Point-in-time observability for one console byte queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteQueueSnapshot {
    /// Payload bytes currently retained.
    pub queued_bytes: usize,

    /// Largest observed retained-byte count.
    pub high_water_bytes: usize,

    /// Push attempts rejected by byte or entry capacity.
    pub full_events: u64,

    /// Configured aggregate payload limit.
    pub capacity: usize,
}

/// Shared state between the console port backend (libkrun threads) and the
/// agent relay (tokio background tasks).
///
/// Queue naming follows the **guest's perspective**: `tx_ring` = "bytes
/// transmitted by the guest agent", `rx_ring` = "bytes received by the guest
/// agent".
pub struct ConsoleSharedState {
    /// Trusted lifecycle control shares no capacity with SDK input.
    pub(crate) workload_control: Arc<WorkloadControl>,
    /// User pause or recovery fence for new guest operations and idle policy.
    pub resident_paused: Arc<AtomicBool>,
    /// Guest → Host: console TX thread pushes byte chunks, relay pops them.
    pub tx_ring: ByteQueue,

    /// Host → Guest: relay pushes byte chunks, console RX thread pops them.
    pub rx_ring: ByteQueue,

    /// Wakes the relay: "tx_ring has data from the guest."
    pub tx_wake: WakePipe,

    /// Wakes the console RX thread: "rx_ring has data for the guest."
    pub rx_wake: WakePipe,

    /// Wakes a blocked guest→host producer after the relay frees `tx_ring` capacity.
    pub tx_capacity_wake: WakePipe,

    /// Wakes a blocked host→guest producer after libkrun frees `rx_ring` capacity.
    pub rx_capacity_wake: WakePipe,

    /// Whether a relay write has been blocked on this input lane for 60 seconds.
    pub(crate) input_stalled: watch::Sender<bool>,

    /// Stops blocked console producers during teardown.
    closed: AtomicBool,
}

/// Console port backend backed by [`ConsoleSharedState`].
///
/// Passed to `VmBuilder::console(|c| c.custom("agent", backend))`. The
/// libkrun console device calls [`read`](ConsolePortBackend::read) from the
/// RX thread and [`write`](ConsolePortBackend::write) from the TX thread —
/// both via `&self`, so all operations are lock-free through the underlying
/// `ArrayQueue`.
pub struct AgentConsoleBackend {
    #[cfg(unix)]
    shared: Arc<ConsoleSharedState>,
    /// Leftover bytes from a previous read that didn't fit in the caller's
    /// buffer. Protected by a Mutex because `read(&self)` takes `&self`.
    /// Only the RX thread calls `read`, so contention is zero.
    #[cfg(unix)]
    pending: Mutex<Option<QueuedBytes>>,

    /// Size of the guest descriptor that most recently found `tx_ring` full.
    #[cfg(unix)]
    blocked_write_len: AtomicUsize,
}

#[cfg(windows)]
pub(crate) struct AgentConsolePipeBridge {
    task: JoinHandle<()>,
}

/// Bridges an out-of-process Unix stream (such as the `unkernel` host worker's
/// `AF_VSOCK` proxy) into [`ConsoleSharedState`] so [`crate::relay::AgentRelay`] operates
/// identically across in-process `libkrun` and out-of-process VMM backends.
#[cfg(unix)]
pub struct AgentConsoleStreamBridge {
    task: JoinHandle<()>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ConsoleSharedState {
    /// Create shared state with the default queue capacity.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_QUEUE_BYTE_CAPACITY)
    }

    /// Create shared state with a specific byte capacity in each direction.
    pub fn with_capacity(byte_capacity: usize) -> Self {
        Self {
            workload_control: WorkloadControl::new(),
            resident_paused: Arc::new(AtomicBool::new(false)),
            tx_ring: ByteQueue::new(byte_capacity),
            rx_ring: ByteQueue::new(byte_capacity),
            tx_wake: WakePipe::new(),
            rx_wake: WakePipe::new(),
            tx_capacity_wake: WakePipe::new(),
            rx_capacity_wake: WakePipe::new(),
            input_stalled: watch::channel(false).0,
            closed: AtomicBool::new(false),
        }
    }

    /// Unblock console producers because the runtime is shutting down.
    pub fn close(&self) {
        self.workload_control.close();
        self.closed.store(true, Ordering::Release);
        self.tx_capacity_wake.wake();
        self.rx_capacity_wake.wake();
        self.tx_wake.wake();
        self.rx_wake.wake();
    }

    /// Return whether no more console data should be admitted.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    async fn bridge_bidirectional<R, W>(self: Arc<Self>, reader: R, writer: W) -> io::Result<()>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let reader_shared = Arc::clone(&self);
        let mut reader_task =
            tokio::spawn(async move { reader_shared.bridge_guest_to_host(reader).await });
        let mut writer_task = tokio::spawn(async move { self.bridge_host_to_guest(writer).await });

        tokio::select! {
            result = &mut reader_task => {
                writer_task.abort();
                result.map_err(io::Error::other)?
            }
            result = &mut writer_task => {
                reader_task.abort();
                result.map_err(io::Error::other)?
            }
        }
    }

    async fn bridge_guest_to_host<R: AsyncRead + Unpin>(
        self: Arc<Self>,
        mut reader: R,
    ) -> io::Result<()> {
        let mut buf = vec![0u8; STREAM_BRIDGE_BUFFER_SIZE];

        loop {
            if self.is_closed() {
                return Ok(());
            }
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }

            Arc::clone(&self)
                .push_tx_lossless(Bytes::copy_from_slice(&buf[..n]))
                .await;
            self.tx_wake.wake();
        }
    }

    async fn bridge_host_to_guest<W: AsyncWrite + Unpin>(
        self: Arc<Self>,
        mut writer: W,
    ) -> io::Result<()> {
        loop {
            if self.is_closed() {
                return Ok(());
            }
            let mut wrote = false;
            while let Some(chunk) = self.rx_ring.pop() {
                writer.write_all(&chunk).await?;
                drop(chunk);
                self.rx_capacity_wake.wake();
                wrote = true;
            }

            if wrote {
                writer.flush().await?;
                continue;
            }

            self.rx_wake.drain();
            if self.rx_ring.queued_bytes() != 0 {
                continue;
            }
            let shared_for_wait = Arc::clone(&self);
            let _ = task::spawn_blocking(move || {
                shared_for_wait
                    .rx_wake
                    .wait_timeout(STREAM_BRIDGE_WAIT_TIMEOUT)
            })
            .await;
        }
    }

    async fn push_tx_lossless(self: Arc<Self>, mut chunk: Bytes) {
        loop {
            match self.tx_ring.push(chunk) {
                Ok(()) => return,
                Err(returned) => {
                    chunk = returned;
                    if self.is_closed() {
                        return;
                    }

                    // Drain then re-check before sleeping so a pop racing this transition cannot be lost.
                    self.tx_capacity_wake.drain();
                    if self.tx_ring.can_fit(chunk.len()) {
                        continue;
                    }
                    let shared_for_wait = Arc::clone(&self);
                    let _ = task::spawn_blocking(move || {
                        shared_for_wait
                            .tx_capacity_wake
                            .wait_timeout(STREAM_BRIDGE_WAIT_TIMEOUT)
                    })
                    .await;
                }
            }
        }
    }
}

impl ByteQueue {
    /// Create a queue with an exact aggregate byte limit.
    pub fn new(byte_capacity: usize) -> Self {
        let entry_capacity = byte_capacity
            .div_ceil(QUEUE_ENTRY_GRANULE)
            .clamp(1, MAX_QUEUE_ENTRIES);
        Self {
            entries: ArrayQueue::new(entry_capacity),
            queued_bytes: Arc::new(AtomicUsize::new(0)),
            high_water_bytes: AtomicUsize::new(0),
            full_events: AtomicU64::new(0),
            byte_capacity,
        }
    }

    /// Push one owned byte region if both byte and entry capacity permit it.
    pub fn push(&self, bytes: impl Into<Bytes>) -> Result<(), Bytes> {
        let bytes = bytes.into();
        let len = bytes.len();

        let reserved_bytes = loop {
            let queued = self.queued_bytes.load(Ordering::Acquire);
            let Some(next) = queued.checked_add(len) else {
                self.full_events.fetch_add(1, Ordering::Relaxed);
                return Err(bytes);
            };
            if next > self.byte_capacity {
                self.full_events.fetch_add(1, Ordering::Relaxed);
                return Err(bytes);
            }
            if self
                .queued_bytes
                .compare_exchange_weak(queued, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break next;
            }
        };
        self.high_water_bytes
            .fetch_max(reserved_bytes, Ordering::Relaxed);

        let queued = QueuedBytes {
            bytes,
            charge: ByteCharge {
                queued_bytes: Arc::clone(&self.queued_bytes),
                remaining: len,
            },
        };
        if let Err(queued) = self.entries.push(queued) {
            self.full_events.fetch_add(1, Ordering::Relaxed);
            return Err(queued.into_unqueued());
        }
        Ok(())
    }

    /// Pop one fragment. Its unread-byte charge follows the returned owner.
    pub fn pop(&self) -> Option<QueuedBytes> {
        self.entries.pop()
    }

    /// Return whether a fragment of `len` bytes can be admitted now.
    pub fn can_fit(&self, len: usize) -> bool {
        self.queued_bytes
            .load(Ordering::Acquire)
            .checked_add(len)
            .is_some_and(|next| next <= self.byte_capacity)
            && !self.entries.is_full()
    }

    /// Current queued payload bytes.
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    /// Configured aggregate byte capacity.
    pub fn capacity(&self) -> usize {
        self.byte_capacity
    }

    /// Capture bounded queue occupancy and saturation counters.
    pub fn snapshot(&self) -> ByteQueueSnapshot {
        ByteQueueSnapshot {
            queued_bytes: self.queued_bytes(),
            high_water_bytes: self.high_water_bytes.load(Ordering::Acquire),
            full_events: self.full_events.load(Ordering::Relaxed),
            capacity: self.capacity(),
        }
    }
}

impl QueuedBytes {
    /// Remaining unread bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return whether the fragment cursor reached its end.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Copy and release up to `out.len()` bytes from the front of the fragment.
    #[cfg(unix)]
    fn copy_prefix_into(&mut self, out: &mut [u8]) -> usize {
        let len = self.len().min(out.len());
        out[..len].copy_from_slice(&self.bytes[..len]);
        self.bytes.advance(len);
        self.charge.release(len);
        len
    }

    /// Remove a failed queue admission while returning the caller's original bytes.
    fn into_unqueued(mut self) -> Bytes {
        let remaining = self.charge.remaining;
        self.charge.release(remaining);
        mem::take(&mut self.bytes)
    }
}

impl ByteCharge {
    fn release(&mut self, bytes: usize) {
        debug_assert!(bytes <= self.remaining);
        if bytes == 0 {
            return;
        }
        self.remaining -= bytes;
        self.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
    }
}

impl AgentConsoleBackend {
    /// Create a new backend from shared state.
    pub fn new(shared: Arc<ConsoleSharedState>) -> Self {
        #[cfg(unix)]
        {
            Self {
                shared,
                pending: Mutex::new(None),
                blocked_write_len: AtomicUsize::new(0),
            }
        }

        #[cfg(windows)]
        {
            let _ = shared;
            Self {}
        }
    }
}

#[cfg(windows)]
impl AgentConsolePipeBridge {
    pub(crate) fn spawn(
        pipe_name: impl Into<OsString>,
        shared: Arc<ConsoleSharedState>,
        handle: &Handle,
    ) -> io::Result<Self> {
        let pipe_name = pipe_name.into();
        let server = {
            let _guard = handle.enter();
            ServerOptions::new()
                .first_pipe_instance(true)
                .pipe_mode(PipeMode::Byte)
                .create(&pipe_name)?
        };

        let task = handle.spawn(async move {
            if let Err(error) = Self::run(server, shared).await {
                tracing::warn!(error = %error, "agent console named-pipe bridge stopped");
            }
        });

        Ok(Self { task })
    }

    async fn run(server: NamedPipeServer, shared: Arc<ConsoleSharedState>) -> io::Result<()> {
        server.connect().await?;
        tracing::debug!("agent console named-pipe bridge connected");

        let (reader, writer) = tokio::io::split(server);
        shared.bridge_bidirectional(reader, writer).await
    }
}

#[cfg(unix)]
impl AgentConsoleStreamBridge {
    /// Spawn a background task that accepts one Unix stream connection on
    /// `listener` and bridges bytes bidirectionally with `shared`.
    pub fn spawn(listener: UnixListener, shared: Arc<ConsoleSharedState>) -> Self {
        let task = tokio::spawn(async move {
            if let Err(err) = Self::run(listener, shared).await {
                tracing::debug!(error = %err, "agent console stream bridge ended");
            }
        });
        Self { task }
    }

    /// Abort the background bridge task during teardown.
    pub fn abort(&self) {
        self.task.abort();
    }

    async fn run(listener: UnixListener, shared: Arc<ConsoleSharedState>) -> io::Result<()> {
        let (stream, _) = listener.accept().await?;
        tracing::debug!("agent console unix-stream bridge connected");

        let (reader, writer) = tokio::io::split(stream);
        shared.bridge_bidirectional(reader, writer).await
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for ConsoleSharedState {
    fn default() -> Self {
        Self::new()
    }
}

impl AsRef<[u8]> for QueuedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Deref for QueuedBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_ref()
    }
}

impl Drop for ByteCharge {
    fn drop(&mut self) {
        self.release(self.remaining);
    }
}

#[cfg(windows)]
impl Drop for AgentConsolePipeBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(unix)]
impl Drop for AgentConsoleStreamBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(unix)]
impl ConsolePortBackend for AgentConsoleBackend {
    /// Read bytes destined for the guest (host → guest).
    ///
    /// Serves from leftover bytes first, then pops from `rx_ring`. Returns
    /// `WouldBlock` if both are empty. Never truncates — excess bytes are
    /// buffered for the next call.
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        // Reset the wake pipe before checking queues so future host->guest
        // notifications are not lost if the VMM uses edge-triggered polling.
        self.shared.rx_wake.drain();

        if buf.is_empty() {
            return Ok(0);
        }

        let mut pending = self.pending.lock().unwrap();
        let mut written = 0;

        // The queue stores independently-owned fragments so shared-arena bulk can retain its
        // zero-copy payload. Virtio-console is still a byte stream, however, and returning after a
        // tiny incarnation or header fragment wastes an entire guest descriptor and interrupt.
        // Fill the caller's descriptor across fragment boundaries while preserving exact order.
        while written < buf.len() {
            if pending.is_none() {
                *pending = self.shared.rx_ring.pop();
            }
            let Some(chunk) = pending.as_mut() else {
                break;
            };

            written += chunk.copy_prefix_into(&mut buf[written..]);
            if chunk.is_empty() {
                pending.take();
            }
        }

        if written == 0 {
            Err(io::ErrorKind::WouldBlock.into())
        } else {
            // One notification covers every fragment whose capacity this read released.
            self.shared.rx_capacity_wake.wake();
            Ok(written)
        }
    }

    /// Write bytes from the guest (guest → host).
    ///
    /// Pushes a byte chunk to `tx_ring` and wakes the relay. Returns
    /// `WouldBlock` if the ring is full.
    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        if self.shared.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }

        self.shared
            .tx_ring
            .push(Bytes::copy_from_slice(buf))
            .map_err(|_| {
                self.blocked_write_len.store(buf.len(), Ordering::Release);
                io::Error::from(io::ErrorKind::WouldBlock)
            })?;
        self.blocked_write_len.store(0, Ordering::Release);
        self.shared.tx_wake.wake();
        Ok(buf.len())
    }

    /// Returns the read end of `rx_wake` for `poll()`-based blocking in the
    /// console RX thread.
    fn read_wake_fd(&self) -> RawFd {
        self.shared.rx_wake.as_raw_fd()
    }

    fn wait_until_writable(&self) {
        loop {
            let blocked_len = self.blocked_write_len.load(Ordering::Acquire).max(1);
            if self.shared.is_closed() || self.shared.tx_ring.can_fit(blocked_len) {
                return;
            }

            // Drain then re-check before sleeping so a pop racing this transition cannot be lost.
            self.shared.tx_capacity_wake.drain();
            if self.shared.is_closed() || self.shared.tx_ring.can_fit(blocked_len) {
                return;
            }
            let _ = self
                .shared
                .tx_capacity_wake
                .wait_timeout(Duration::from_secs(60));
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use tokio::net::UnixStream;
    #[cfg(unix)]
    use tokio::time::Instant;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn backend_write_and_read_roundtrip() {
        let shared = Arc::new(ConsoleSharedState::new());
        let backend = AgentConsoleBackend::new(Arc::clone(&shared));

        // Guest writes "hello".
        assert_eq!(backend.write(b"hello").unwrap(), 5);

        // Relay pops from tx_ring.
        let chunk = shared.tx_ring.pop().unwrap();
        assert_eq!(chunk.as_ref(), b"hello");

        // Relay pushes response to rx_ring.
        shared.rx_ring.push(b"world".to_vec()).unwrap();
        shared.rx_wake.wake();

        // Guest reads.
        let mut buf = [0u8; 16];
        let n = backend.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"world");
    }

    #[cfg(unix)]
    #[test]
    fn backend_read_empty_returns_would_block() {
        let shared = Arc::new(ConsoleSharedState::new());
        let backend = AgentConsoleBackend::new(shared);

        let mut buf = [0u8; 16];
        let err = backend.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[cfg(unix)]
    #[test]
    fn backend_read_fills_one_guest_buffer_across_fragments() {
        let shared = Arc::new(ConsoleSharedState::new());
        let backend = AgentConsoleBackend::new(Arc::clone(&shared));

        // Shared bulk arrives as an incarnation, public header, and retained payload. The guest
        // should observe one continuous read rather than three undersized virtio descriptors.
        shared.rx_ring.push(Bytes::from_static(b"inc")).unwrap();
        shared.rx_ring.push(Bytes::from_static(b"hdr")).unwrap();
        shared.rx_ring.push(Bytes::from_static(b"payload")).unwrap();

        let mut first = [0u8; 10];
        let n = backend.read(&mut first).unwrap();
        assert_eq!(n, first.len());
        assert_eq!(&first, b"inchdrpayl");

        let mut second = [0u8; 8];
        let n = backend.read(&mut second).unwrap();
        assert_eq!(&second[..n], b"oad");
        assert_eq!(
            backend.read(&mut second).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[cfg(unix)]
    #[test]
    fn backend_write_full_returns_would_block() {
        let shared = Arc::new(ConsoleSharedState::with_capacity(1));
        let backend = AgentConsoleBackend::new(shared);

        // First push succeeds.
        assert!(backend.write(b"a").is_ok());
        // Second push fails — ring is full.
        let err = backend.write(b"b").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn byte_queue_releases_exact_capacity_on_pop() {
        let queue = ByteQueue::new(8);
        queue.push(Bytes::from_static(b"12345678")).unwrap();
        assert_eq!(queue.queued_bytes(), 8);
        assert!(queue.push(Bytes::from_static(b"x")).is_err());

        assert_eq!(queue.pop().unwrap().as_ref(), b"12345678");
        assert_eq!(queue.queued_bytes(), 0);
        queue.push(Bytes::from_static(b"x")).unwrap();
        assert_eq!(
            queue.snapshot(),
            ByteQueueSnapshot {
                queued_bytes: 1,
                high_water_bytes: 8,
                full_events: 1,
                capacity: 8,
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn backend_capacity_wait_sleeps_until_consumer_pops() {
        let shared = Arc::new(ConsoleSharedState::with_capacity(1));
        let backend = AgentConsoleBackend::new(Arc::clone(&shared));
        backend.write(b"a").unwrap();
        assert_eq!(
            backend.write(b"b").unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            backend.wait_until_writable();
            done_tx.send(()).unwrap();
        });
        assert!(
            done_rx.recv_timeout(Duration::from_millis(25)).is_err(),
            "waiter returned while the byte queue was still full"
        );

        shared.tx_ring.pop().unwrap();
        shared.tx_capacity_wake.wake();
        done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        waiter.join().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stream_bridge_roundtrips_guest_and_host_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("console-bridge.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let shared = Arc::new(ConsoleSharedState::new());
        let _bridge = AgentConsoleStreamBridge::spawn(listener, Arc::clone(&shared));

        // Preload host->guest bytes before the peer connects (mirrors preloaded core.bootstrap).
        shared
            .rx_ring
            .push(Bytes::from_static(b"bootstrap"))
            .unwrap();
        shared.rx_wake.wake();

        let mut peer = UnixStream::connect(&sock_path).await.unwrap();
        let mut buf = [0u8; 9];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"bootstrap");

        peer.write_all(b"ready").await.unwrap();
        peer.flush().await.unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        let received = loop {
            if let Some(chunk) = shared.tx_ring.pop() {
                break chunk;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for bridged guest bytes"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert_eq!(received.as_ref(), b"ready");
        shared.close();
    }

    #[cfg(unix)]
    #[test]
    fn backend_read_drains_rx_wake_pipe() {
        let shared = Arc::new(ConsoleSharedState::new());
        let backend = AgentConsoleBackend::new(Arc::clone(&shared));

        shared.rx_ring.push(b"ping".to_vec()).unwrap();
        shared.rx_wake.wake();

        let mut pollfd = libc::pollfd {
            fd: backend.read_wake_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut pollfd, 1, 0) };
        assert_eq!(ret, 1, "wake pipe should be readable before read()");
        assert_ne!(pollfd.revents & libc::POLLIN, 0);

        let mut buf = [0u8; 8];
        let n = backend.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");

        pollfd.revents = 0;
        let ret = unsafe { libc::poll(&mut pollfd, 1, 0) };
        assert_eq!(ret, 0, "wake pipe should be drained by read()");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn named_pipe_bridge_exchanges_agent_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::windows::named_pipe::ClientOptions;

        let pipe_name = unique_named_pipe("console-bridge");
        let shared = Arc::new(ConsoleSharedState::new());
        let _bridge = AgentConsolePipeBridge::spawn(
            &pipe_name,
            Arc::clone(&shared),
            &tokio::runtime::Handle::current(),
        )
        .unwrap();
        let mut client = ClientOptions::new().open(&pipe_name).unwrap();

        client.write_all(b"guest-ready").await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Some(bytes) = shared.tx_ring.pop() {
                    assert_eq!(bytes.as_ref(), b"guest-ready");
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();

        shared.rx_ring.push(b"host-ack".to_vec()).unwrap();
        shared.rx_wake.wake();

        let mut buf = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"host-ack");
    }

    #[cfg(windows)]
    fn unique_named_pipe(name: &str) -> String {
        let id =
            std::sync::atomic::AtomicU64::new(0).fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!(r"\\.\pipe\msb-runtime-{name}-{}-{id}", std::process::id())
    }
}
