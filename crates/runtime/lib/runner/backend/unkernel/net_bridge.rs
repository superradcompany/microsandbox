//! L2 Ethernet frame bridge connecting `unkernel`'s `kwnet` device to `SmoltcpNetwork`.

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
#[cfg(windows)]
use std::path::Path;
use std::sync::{Arc, Mutex};
#[cfg(windows)]
use std::time::Duration;

use msb_krun::backends::net::{NetBackend, ReadError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::io::{Interest, unix::AsyncFd};
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};
use tokio::task::JoinHandle;
#[cfg(windows)]
use tokio::time;

use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Size of the `virtio_net_hdr_v1` prefix prepended by [`NetBackend::read_frame`].
const VIRTIO_NET_HDR_LEN: usize = 12;

/// Upper bound on one framed L2 Ethernet packet transferred over `net.sock`.
const MAX_ETHERNET_FRAME_BYTES: usize = 65_536;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Bidirectional local-stream bridge (Unix socket or Windows named pipe)
/// connecting an out-of-process `unkernel` `kwnet` `NetDevice` to an in-process
/// [`NetBackend`] (`SmoltcpBackend`).
///
/// Each Ethernet frame is framed as `[u32 big-endian length][raw L2 frame]`,
/// stripping `SmoltcpBackend`'s 12-byte `virtio_net_hdr_v1` on RX and passing
/// `hdr_len = 0` on TX.
pub struct NetFrameStreamBridge {
    task: JoinHandle<()>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetFrameStreamBridge {
    /// Spawn the framed L2 Ethernet bridge on `listener`, forwarding packets to
    /// and from `backend` until the peer disconnects or this handle is dropped.
    #[cfg(unix)]
    pub fn spawn(
        listener: UnixListener,
        backend: Box<dyn NetBackend + Send>,
    ) -> RuntimeResult<Self> {
        let dup_fd = dup_cloexec(backend.raw_socket_fd())?;
        // SAFETY: `OwnedFd` keeps the duplicated descriptor open and valid until `AsyncFd` drops it.
        let rx_wake = unsafe { AsyncFd::register_with_interest(dup_fd, Interest::READABLE) }
            .map_err(|err| RuntimeError::Custom(format!("register wasm net wake fd: {err}")))?;
        let backend = Arc::new(Mutex::new(backend));

        let task = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (sock_rx, mut sock_tx) = stream.into_split();

            let tx_backend = Arc::clone(&backend);
            let tx_task = tokio::spawn(Self::run_tx_loop(sock_rx, tx_backend));

            let mut scratch = vec![0u8; VIRTIO_NET_HDR_LEN + MAX_ETHERNET_FRAME_BYTES];
            let mut batch = Vec::new();
            'rx: loop {
                drain_backend_rx(&backend, &mut scratch, &mut batch);
                for eth in batch.drain(..) {
                    let len = (eth.len() as u32).to_be_bytes();
                    if sock_tx.write_all(&len).await.is_err()
                        || sock_tx.write_all(&eth).await.is_err()
                    {
                        break 'rx;
                    }
                }

                match rx_wake.readable().await {
                    Ok(mut guard) => {
                        // Clear readiness before draining so any frame pushed after
                        // `read_frame()` drains `rx_wake` triggers a fresh wakeup.
                        guard.clear_ready();
                    }
                    Err(_) => break 'rx,
                }
            }

            tx_task.abort();
        });

        Ok(Self { task })
    }

    /// Spawn the framed L2 Ethernet bridge on a Windows byte-mode named pipe,
    /// forwarding packets to and from `backend` until the peer disconnects or
    /// this handle is dropped.
    #[cfg(windows)]
    pub fn spawn_named_pipe(
        pipe_name: &Path,
        backend: Box<dyn NetBackend + Send>,
    ) -> RuntimeResult<Self> {
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .pipe_mode(PipeMode::Byte)
            .create(pipe_name)
            .map_err(|err| {
                RuntimeError::Custom(format!(
                    "create wasm network pipe {}: {err}",
                    pipe_name.display()
                ))
            })?;
        let backend = Arc::new(Mutex::new(backend));

        let task = tokio::spawn(async move {
            if server.connect().await.is_err() {
                return;
            }
            let (pipe_rx, mut pipe_tx) = tokio::io::split(server);

            let tx_backend = Arc::clone(&backend);
            let tx_task = tokio::spawn(Self::run_tx_loop(pipe_rx, tx_backend));

            let mut scratch = vec![0u8; VIRTIO_NET_HDR_LEN + MAX_ETHERNET_FRAME_BYTES];
            let mut batch = Vec::new();
            'rx: loop {
                drain_backend_rx(&backend, &mut scratch, &mut batch);
                if batch.is_empty() {
                    time::sleep(Duration::from_millis(1)).await;
                    continue;
                }
                for eth in batch.drain(..) {
                    let len = (eth.len() as u32).to_be_bytes();
                    if pipe_tx.write_all(&len).await.is_err()
                        || pipe_tx.write_all(&eth).await.is_err()
                    {
                        break 'rx;
                    }
                }
            }

            tx_task.abort();
        });

        Ok(Self { task })
    }

    async fn run_tx_loop<R: AsyncRead + Unpin>(
        mut rx: R,
        backend: Arc<Mutex<Box<dyn NetBackend + Send>>>,
    ) {
        let mut len_buf = [0u8; 4];
        let mut frame = Vec::new();
        loop {
            if rx.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let frame_len = u32::from_be_bytes(len_buf) as usize;
            if frame_len == 0 || frame_len > MAX_ETHERNET_FRAME_BYTES {
                tracing::debug!(frame_len, "dropping invalid wasm TX frame length");
                break;
            }
            frame.resize(frame_len, 0);
            if rx.read_exact(&mut frame).await.is_err() {
                break;
            }
            if let Ok(mut guard) = backend.lock() {
                complete_kwnet_tx_checksum(&mut frame);
                let _ = guard.write_frame(0, &mut frame);
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for NetFrameStreamBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
fn dup_cloexec(raw_fd: RawFd) -> RuntimeResult<OwnedFd> {
    // SAFETY: Standard POSIX `fcntl(F_DUPFD_CLOEXEC)` on an open wake-pipe fd.
    let duped = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(RuntimeError::Custom(format!(
            "dup wasm net wake fd: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `duped` is a newly created file descriptor owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

fn drain_backend_rx(
    backend: &Mutex<Box<dyn NetBackend + Send>>,
    scratch: &mut [u8],
    out: &mut Vec<Vec<u8>>,
) {
    let Ok(mut guard) = backend.lock() else {
        return;
    };
    loop {
        match guard.read_frame(scratch) {
            Ok(n) if n > VIRTIO_NET_HDR_LEN => {
                out.push(scratch[VIRTIO_NET_HDR_LEN..n].to_vec());
            }
            Ok(_) => {}
            Err(ReadError::NothingRead) => break,
            Err(_) => break,
        }
    }
}

/// Complete Linux `CHECKSUM_PARTIAL` L4 checksums left by `unkernel`'s `kwnet`
/// driver (`NETIF_F_HW_CSUM`) so `smoltcp`'s strict RX checksum validation
/// accepts guest IPv4 (TCP/UDP) and IPv6 (TCP/UDP/ICMPv6) frames.
pub(crate) fn complete_kwnet_tx_checksum(frame: &mut [u8]) {
    if frame.len() < 14 {
        return;
    }

    match [frame[12], frame[13]] {
        [0x08, 0x00] => complete_kwnet_ipv4_tx_checksum(frame),
        [0x86, 0xdd] => complete_kwnet_ipv6_tx_checksum(frame),
        _ => {}
    }
}

fn complete_kwnet_ipv4_tx_checksum(frame: &mut [u8]) {
    if frame.len() < 14 + 20 {
        return;
    }

    let ip_start = 14;
    let version = frame[ip_start] >> 4;
    let ihl = usize::from(frame[ip_start] & 0x0f) * 4;
    if version != 4 || ihl < 20 || frame.len() < ip_start + ihl {
        return;
    }

    let total_len = usize::from(u16::from_be_bytes([
        frame[ip_start + 2],
        frame[ip_start + 3],
    ]));
    if total_len < ihl || ip_start + total_len > frame.len() {
        return;
    }

    // Skip non-initial IPv4 fragments; L4 headers are only in fragment 0.
    let frag = u16::from_be_bytes([frame[ip_start + 6], frame[ip_start + 7]]);
    if (frag & 0x3fff) != 0 {
        return;
    }

    let proto = frame[ip_start + 9];
    let l4_start = ip_start + ihl;
    let l4_end = ip_start + total_len;
    let l4_len = l4_end - l4_start;
    let csum_rel = match proto {
        6 if l4_len >= 20 => 16,
        17 if l4_len >= 8 => 6,
        _ => return,
    };

    let csum_off = l4_start + csum_rel;
    let existing = u16::from_be_bytes([frame[csum_off], frame[csum_off + 1]]);
    if proto == 17 && existing == 0 {
        return;
    }

    // Linux `CHECKSUM_PARTIAL` seeds the L4 checksum field with the folded
    // non-complemented IPv4 pseudo-header sum.
    let mut pseudo: u32 = 0;
    for chunk in frame[ip_start + 12..ip_start + 20].as_chunks::<2>().0 {
        pseudo += u32::from(u16::from_be_bytes(*chunk));
    }
    pseudo += u32::from(proto);
    pseudo += l4_len as u32;
    finalize_partial_l4_checksum(frame, l4_start, l4_end, csum_off, proto, pseudo);
}

fn complete_kwnet_ipv6_tx_checksum(frame: &mut [u8]) {
    if frame.len() < 14 + 40 {
        return;
    }

    let ip_start = 14;
    if (frame[ip_start] >> 4) != 6 {
        return;
    }

    let payload_len = usize::from(u16::from_be_bytes([
        frame[ip_start + 4],
        frame[ip_start + 5],
    ]));
    let packet_end = ip_start + 40 + payload_len;
    if packet_end > frame.len() {
        return;
    }

    // Walk standard IPv6 extension headers until the upper-layer protocol.
    let mut next_hdr = frame[ip_start + 6];
    let mut offset = ip_start + 40;
    loop {
        match next_hdr {
            // Hop-by-Hop (0), Routing (43), Destination Options (60).
            0 | 43 | 60 => {
                if offset + 2 > packet_end {
                    return;
                }
                let hdr_len = (usize::from(frame[offset + 1]) + 1) * 8;
                if offset + hdr_len > packet_end {
                    return;
                }
                next_hdr = frame[offset];
                offset += hdr_len;
            }
            // Fragment (44): only complete L4 checksums on fragment offset 0.
            44 => {
                if offset + 8 > packet_end {
                    return;
                }
                let frag_off = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]) >> 3;
                if frag_off != 0 {
                    return;
                }
                next_hdr = frame[offset];
                offset += 8;
            }
            _ => break,
        }
    }

    let l4_start = offset;
    let l4_end = packet_end;
    let l4_len = l4_end.saturating_sub(l4_start);
    let csum_rel = match next_hdr {
        6 if l4_len >= 20 => 16, // TCP
        17 if l4_len >= 8 => 6,  // UDP
        58 if l4_len >= 4 => 2,  // ICMPv6
        _ => return,
    };

    let csum_off = l4_start + csum_rel;

    // RFC 8200 IPv6 pseudo-header: 16-byte src + 16-byte dst + u32 upper-layer
    // packet length + u32 next-header.
    let mut pseudo: u32 = 0;
    for chunk in frame[ip_start + 8..ip_start + 40].as_chunks::<2>().0 {
        pseudo += u32::from(u16::from_be_bytes(*chunk));
    }
    pseudo += (l4_len as u32) >> 16;
    pseudo += (l4_len as u32) & 0xffff;
    pseudo += u32::from(next_hdr);

    finalize_partial_l4_checksum(frame, l4_start, l4_end, csum_off, next_hdr, pseudo);
}

fn finalize_partial_l4_checksum(
    frame: &mut [u8],
    l4_start: usize,
    l4_end: usize,
    csum_off: usize,
    proto: u8,
    pseudo: u32,
) {
    let existing = u16::from_be_bytes([frame[csum_off], frame[csum_off + 1]]);
    let pseudo_folded = fold_internet_checksum(pseudo);

    if existing != pseudo_folded {
        return;
    }

    // Compute the full RFC 1071 ones'-complement L4 checksum.
    frame[csum_off] = 0;
    frame[csum_off + 1] = 0;
    let mut sum = u32::from(pseudo_folded);
    let (chunks, remainder) = frame[l4_start..l4_end].as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [last] = remainder {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    let mut completed = !fold_internet_checksum(sum);
    if proto == 17 && completed == 0 {
        completed = 0xffff;
    }
    let bytes = completed.to_be_bytes();
    frame[csum_off] = bytes[0];
    frame[csum_off + 1] = bytes[1];
}

pub(crate) fn fold_internet_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}
