//! Raw L2 Ethernet frame channel connecting any guest NIC (`kwnet`, Wasm worker,
//! or custom bridge) directly to [`SmoltcpNetwork`](crate::network::SmoltcpNetwork).

#[cfg(unix)]
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use microsandbox_types::{NetworkRateLimitDirection, NetworkRateLimiterConfig};

use super::shared::SharedState;
use crate::engine::rate_limit::RateLimiter;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Direct raw Ethernet frame channel into a running [`SmoltcpNetwork`](crate::network::SmoltcpNetwork).
///
/// Carries bare L2 Ethernet frames without a `virtio_net_hdr_v1` prefix so non-libkrun
/// VMMs (`unkernel` over UniFFI or WebAssembly) share the exact same packet, policy,
/// DNS, proxy, TLS, and secrets engine.
#[derive(Clone)]
pub struct FrameChannel {
    shared: Arc<SharedState>,
    rate_limiter: Option<Arc<Mutex<RateLimiter>>>,
    started_at: Instant,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl FrameChannel {
    /// Wrap shared ring queues for direct L2 frame I/O, optionally enforcing rate limits.
    pub(crate) fn new(
        shared: Arc<SharedState>,
        rate_limiter: Option<&NetworkRateLimiterConfig>,
    ) -> Self {
        Self {
            shared,
            rate_limiter: rate_limiter.map(|cfg| Arc::new(Mutex::new(RateLimiter::new(cfg)))),
            started_at: Instant::now(),
        }
    }

    fn allow_frame(&self, direction: NetworkRateLimitDirection, byte_len: usize) -> bool {
        let Some(limiter) = self.rate_limiter.as_ref() else {
            return true;
        };
        let now_ms = self
            .started_at
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        let Ok(mut guard) = limiter.lock() else {
            return false;
        };
        guard.try_consume(direction, byte_len as u64, 1, now_ms)
    }

    /// Submit one raw Ethernet frame sent by the guest (`guest -> smoltcp`).
    ///
    /// Drops the frame on queue overflow or egress rate-limit exhaustion like a lossy NIC ring.
    pub fn push_tx(&self, frame: Vec<u8>) {
        let frame_len = frame.len();
        if !self.allow_frame(NetworkRateLimitDirection::Egress, frame_len) {
            return;
        }

        if self.shared.tx_ring.push(frame).is_err() {
            tracing::debug!("dropping guest network frame because tx_ring is full");
            return;
        }

        self.shared.add_tx_bytes(frame_len);
        self.shared.tx_wake.wake();
    }

    /// Pop one raw Ethernet frame emitted by smoltcp for the guest (`smoltcp -> guest`).
    pub fn pop_rx(&self) -> Option<Vec<u8>> {
        self.shared.rx_wake.drain();
        while let Some(frame) = self.shared.rx_ring.pop() {
            if self.allow_frame(NetworkRateLimitDirection::Ingress, frame.len()) {
                return Some(frame);
            }
        }
        None
    }

    /// Drain up to `max_frames` queued RX frames in a single call to amortize FFI hops.
    pub fn drain_rx(&self, max_frames: usize) -> Vec<Vec<u8>> {
        self.shared.rx_wake.drain();

        let mut out = Vec::new();
        for _ in 0..max_frames {
            let Some(frame) = self.shared.rx_ring.pop() else {
                break;
            };
            if self.allow_frame(NetworkRateLimitDirection::Ingress, frame.len()) {
                out.push(frame);
            }
        }

        out
    }

    /// Return the read-end file descriptor signaled whenever smoltcp pushes an RX frame.
    #[cfg(unix)]
    pub fn rx_wake_fd(&self) -> RawFd {
        self.shared.rx_wake.as_raw_fd()
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_channel_round_trips_tx_and_rx_frames() {
        let shared = Arc::new(SharedState::new(16));
        let channel = FrameChannel::new(Arc::clone(&shared), None);

        channel.push_tx(vec![0xaa, 0xbb, 0xcc]);
        assert_eq!(shared.tx_ring.pop(), Some(vec![0xaa, 0xbb, 0xcc]));

        shared.rx_ring.push(vec![0x01, 0x02]).unwrap();
        shared.rx_ring.push(vec![0x03, 0x04]).unwrap();
        shared.rx_wake.wake();

        let drained = channel.drain_rx(8);
        assert_eq!(drained, vec![vec![0x01, 0x02], vec![0x03, 0x04]]);
        assert_eq!(channel.pop_rx(), None);
    }
}
