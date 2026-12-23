//! Graceful TCP shutdown after a host relay exits with queued data.

#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use smoltcp::socket::tcp;
use tokio::time::Instant;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Allow slow readers to drain, but bound retention when they stop making progress.
pub(crate) const DRAIN_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(test)]
static TEST_DRAIN_IDLE_TIMEOUT_MS: AtomicU64 = AtomicU64::new(0);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Tracks progress while flushing a departed relay's remaining bytes into smoltcp.
#[derive(Default)]
pub(crate) struct DeferredClose {
    last_progress: Option<Instant>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl DeferredClose {
    /// Close after all relay bytes are queued, or reset after a sustained stall.
    ///
    /// `written` counts bytes accepted by smoltcp in this relay pass. Once all
    /// relay data is queued, smoltcp itself sends those bytes before the FIN.
    pub(crate) fn finish(&mut self, socket: &mut tcp::Socket<'_>, pending: bool, written: usize) {
        if !pending {
            self.last_progress = None;
            socket.close();
            return;
        }

        let now = Instant::now();
        let last_progress = self.last_progress.get_or_insert(now);
        if written > 0 {
            *last_progress = now;
        } else if now.duration_since(*last_progress) >= drain_idle_timeout() {
            self.last_progress = None;
            socket.abort();
        }
    }

    /// Time until a stalled drain must be checked, even without network wakeups.
    pub(crate) fn poll_delay(&self) -> Option<Duration> {
        self.last_progress
            .map(|last| drain_idle_timeout().saturating_sub(last.elapsed()))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn drain_idle_timeout() -> Duration {
    #[cfg(test)]
    {
        let override_ms = TEST_DRAIN_IDLE_TIMEOUT_MS.load(Ordering::Relaxed);
        if override_ms > 0 {
            return Duration::from_millis(override_ms);
        }
    }
    DRAIN_IDLE_TIMEOUT
}

#[cfg(test)]
pub(crate) fn set_test_drain_idle_timeout(timeout: Duration) {
    TEST_DRAIN_IDLE_TIMEOUT_MS.store(timeout.as_millis() as u64, Ordering::Relaxed);
}
