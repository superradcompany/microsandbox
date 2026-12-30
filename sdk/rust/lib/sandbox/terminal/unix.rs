//! Terminal resize detection without installing a process-wide signal handler.

use std::os::fd::{AsRawFd, BorrowedFd};
use std::time::Duration;

use tokio::time::{Interval, MissedTickBehavior, interval};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const RESIZE_INTERVAL: Duration = Duration::from_millis(100);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Polls the attached terminal and yields changes in (columns, rows) order.
pub(crate) struct TerminalResize<'a> {
    tty: BorrowedFd<'a>,
    ticker: Interval,
    last_size: (u16, u16),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl<'a> TerminalResize<'a> {
    /// Start from the dimensions already sent to the guest.
    pub(crate) fn new(tty: BorrowedFd<'a>, last_size: (u16, u16)) -> Self {
        let mut ticker = interval(RESIZE_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self {
            tty,
            ticker,
            last_size,
        }
    }

    /// Wait for a size different from the one already sent to the guest.
    pub(crate) async fn changed(&mut self) -> (u16, u16) {
        loop {
            self.ticker.tick().await;

            let mut size = libc::winsize {
                ws_row: 0,
                ws_col: 0,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: The descriptor stays open and the ioctl writes into a valid winsize.
            if unsafe { libc::ioctl(self.tty.as_raw_fd(), libc::TIOCGWINSZ, &mut size) } != 0 {
                continue;
            }

            let size = (size.ws_col, size.ws_row);
            if size != self.last_size {
                self.last_size = size;
                return size;
            }
        }
    }
}
