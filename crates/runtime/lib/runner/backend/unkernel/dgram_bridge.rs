//! Framed `AF_VSOCK` `SOCK_DGRAM` host bridge for `unkernel` workers on Unix.

use std::collections::HashMap;
use std::fs;
use std::os::unix::net::UnixDatagram as StdUnixDatagram;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixDatagram, UnixListener};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Upper bound on one framed `AF_VSOCK` `SOCK_DGRAM` payload over `dgram-bridge.sock`.
const MAX_DGRAM_FRAME_BYTES: usize = 65_536;

/// Maximum concurrent `(host_port, guest_port)` Unix datagram peers held by
/// [`VsockDgramStreamBridge`], matching `crates/vsock` peer-cap behavior.
const MAX_DGRAM_ACTIVE_PEERS: usize = 256;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Bidirectional Unix-stream bridge connecting an out-of-process `unkernel`
/// worker's `AF_VSOCK` `SOCK_DGRAM` bindings to host `AF_UNIX` `SOCK_DGRAM`
/// service sockets.
///
/// Each datagram is framed as
/// `[u32 BE host_port][u32 BE guest_port][u32 BE payload_len][payload]`.
/// Each distinct `(host_port, guest_port)` peer receives its own bound
/// `UnixDatagram` socket inside a short `/tmp/msb-uk-dgram-*` directory so
/// host services can reply cleanly on macOS's 104-byte `sockaddr_un` limit.
pub struct VsockDgramStreamBridge {
    task: JoinHandle<()>,
    _peer_dir: tempfile::TempDir,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl VsockDgramStreamBridge {
    /// Spawn the framed `AF_VSOCK` `SOCK_DGRAM` host bridge on `listener`.
    pub fn spawn(listener: UnixListener, routes: HashMap<u32, PathBuf>) -> RuntimeResult<Self> {
        let peer_dir = tempfile::Builder::new()
            .prefix("msb-uk-dgram-")
            .tempdir_in("/tmp")
            .map_err(|err| {
                RuntimeError::Custom(format!("create wasm vsock dgram peer directory: {err}"))
            })?;
        let peer_dir_path = peer_dir.path().to_path_buf();

        let task = tokio::spawn(Self::run(listener, routes, peer_dir_path));

        Ok(Self {
            task,
            _peer_dir: peer_dir,
        })
    }

    async fn run(listener: UnixListener, routes: HashMap<u32, PathBuf>, peer_dir_path: PathBuf) {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let (mut sock_rx, mut sock_tx) = stream.into_split();
        let (reply_tx, mut reply_rx) = mpsc::channel::<(u32, u32, Vec<u8>)>(256);

        let writer_task = tokio::spawn(async move {
            let mut hdr = [0u8; 12];
            while let Some((host_port, guest_port, payload)) = reply_rx.recv().await {
                hdr[0..4].copy_from_slice(&host_port.to_be_bytes());
                hdr[4..8].copy_from_slice(&guest_port.to_be_bytes());
                hdr[8..12].copy_from_slice(&(payload.len() as u32).to_be_bytes());
                if sock_tx.write_all(&hdr).await.is_err()
                    || sock_tx.write_all(&payload).await.is_err()
                {
                    break;
                }
            }
        });

        let mut peers: HashMap<(u32, u32), (Arc<UnixDatagram>, JoinHandle<()>)> = HashMap::new();
        let mut next_peer_id: u64 = 1;
        let mut hdr = [0u8; 12];
        let mut payload = Vec::new();

        loop {
            if sock_rx.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let host_port = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
            let guest_port = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
            if len > MAX_DGRAM_FRAME_BYTES {
                tracing::debug!(len, "dropping oversized wasm vsock dgram frame");
                break;
            }
            payload.resize(len, 0);
            if len > 0 && sock_rx.read_exact(&mut payload).await.is_err() {
                break;
            }

            let Some(host_socket) = routes.get(&host_port) else {
                continue;
            };

            let key = (host_port, guest_port);
            if !peers.contains_key(&key) {
                if peers.len() >= MAX_DGRAM_ACTIVE_PEERS {
                    tracing::debug!(
                        host_port,
                        guest_port,
                        "dropping wasm vsock dgram peer beyond active limit"
                    );
                    continue;
                }
                let bound_path = peer_dir_path.join(format!("{next_peer_id:x}.sock"));
                next_peer_id += 1;
                let std_sock = match StdUnixDatagram::bind(&bound_path) {
                    Ok(s) => s,
                    Err(err) => {
                        tracing::debug!(
                            path = %bound_path.display(),
                            %err,
                            "failed to bind wasm vsock dgram peer socket"
                        );
                        continue;
                    }
                };
                if let Err(err) = std_sock
                    .set_nonblocking(true)
                    .and_then(|()| std_sock.connect(host_socket))
                {
                    let _ = fs::remove_file(&bound_path);
                    tracing::debug!(
                        host_socket = %host_socket.display(),
                        %err,
                        "failed to connect wasm vsock dgram peer socket"
                    );
                    continue;
                }
                let Ok(tokio_sock) = UnixDatagram::from_std(std_sock) else {
                    let _ = fs::remove_file(&bound_path);
                    continue;
                };
                let sock_arc = Arc::new(tokio_sock);
                let rx_sock = Arc::clone(&sock_arc);
                let rx_reply_tx = reply_tx.clone();
                let rx_task = tokio::spawn(async move {
                    let mut buf = vec![0u8; MAX_DGRAM_FRAME_BYTES];
                    while let Ok(n) = rx_sock.recv(&mut buf).await {
                        if rx_reply_tx
                            .send((host_port, guest_port, buf[..n].to_vec()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                peers.insert(key, (sock_arc, rx_task));
            }

            if let Some((sock_arc, _)) = peers.get(&key) {
                let _ = sock_arc.send(&payload).await;
            }
        }

        for (_, (_, rx_task)) in peers.drain() {
            rx_task.abort();
        }
        writer_task.abort();
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for VsockDgramStreamBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}
