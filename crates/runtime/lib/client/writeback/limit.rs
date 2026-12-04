//! Host-side pressure target without linking the VM runner. Runner builds retain the existing
//! VMM handle so direct-mode disk controllers observe precisely the same atomic updates.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Clone)]
pub(crate) struct WritebackLimit {
    maximum: u64,
    target: Arc<AtomicU64>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl WritebackLimit {
    pub(super) fn new(maximum: u64) -> Self {
        Self {
            maximum,
            target: Arc::new(AtomicU64::new(maximum)),
        }
    }

    pub(super) fn maximum_bytes(&self) -> u64 {
        self.maximum
    }

    pub(super) fn target_bytes(&self) -> u64 {
        self.target.load(Ordering::Acquire)
    }

    pub(super) fn set_target_bytes(&self, target: u64) -> io::Result<()> {
        if target == 0 || target > self.maximum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "writeback target exceeds its immutable admitted range",
            ));
        }
        self.target.store(target, Ordering::Release);
        Ok(())
    }
}
