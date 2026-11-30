//! Fixed recovery contract for the independently confined per-run broker.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;

use super::{
    broker_grants::BrokerGrantSender,
    handle_recovery::{RecoveryIdentity, RecoveryServer},
};
use serde::{Deserialize, Serialize};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Sealed supervisor-to-broker config. Never persist this object in the catalog or expose
/// it through either of the VMM's sockets. This generation admits recovery only; unknown
/// route or future service fields are rejected rather than silently dropped.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerRecoveryConfig {
    /// Private schema generation.
    pub generation: u32,
    /// Exact admitted boot and lineage.
    pub boot: [u8; 16],
    /// Exact supervisor-owned sandbox lineage.
    pub lineage: [u8; 16],
    /// Expected broker bootstrap and final policy digests, in installation order.
    pub policies: [[u8; 32]; 2],
    /// Secret mutual-authentication material and original handle identities.
    pub recovery: RecoveryIdentity,
    /// Presence of optional inherited service capabilities.
    pub metrics: bool,
    /// Presence of the read-only pressure mapping.
    pub pressure: bool,
}

/// Recovery server with the exact VMM lifetime and private readiness pipe.
pub struct PreparedBrokerRecovery {
    boot: [u8; 16],
    policies: [[u8; 32]; 2],
    vmm: OwnedFd,
    ready: File,
    server: RecoveryServer,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl BrokerRecoveryConfig {
    /// Decode the bounded sealed payload before adopting any service handles.
    pub fn decode(bytes: &[u8], policies: [[u8; 32]; 2]) -> io::Result<Self> {
        if bytes.len() > 4096 {
            return Err(invalid());
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if value.generation != 1
            || value.boot == [0; 16]
            || value.lineage == [0; 16]
            || value.policies != policies
            || policies.contains(&[0; 32])
            || value.recovery.log_ring_identity().boot != value.boot
        {
            return Err(invalid());
        }
        Ok(value)
    }

    /// Take ownership only once, in the freshly exec'd fixed-action broker. The parent
    /// injects FD80 directly from its still-gated VMM's pidfd, not from the config.
    ///
    /// # Safety
    /// All listed slots must be exclusively owned by this bootstrap and not wrapped by
    /// other Rust objects. Abort on any error; never attempt an ordinary machine launch.
    pub unsafe fn adopt(self) -> io::Result<PreparedBrokerRecovery> {
        for (slot, required) in [
            (80, true),
            (81, true),
            (82, true),
            (87, self.metrics),
            (88, self.pressure),
            (89, true),
            (90, true),
        ] {
            let flags = unsafe { libc::fcntl(slot, libc::F_GETFD) };
            if flags < 0 {
                if required || io::Error::last_os_error().raw_os_error() != Some(libc::EBADF) {
                    return Err(invalid());
                }
            } else if !required || unsafe { libc::fcntl(slot, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
            {
                return Err(invalid());
            }
        }
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                80,
                0,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let vmm = unsafe { OwnedFd::from_raw_fd(80) };
        let grants = BrokerGrantSender::adopt(unsafe { OwnedFd::from_raw_fd(81) }, self.boot)?;
        let ready = unsafe { File::from_raw_fd(82) };
        use std::os::unix::fs::FileTypeExt;
        if !ready.metadata()?.file_type().is_fifo()
            || unsafe { libc::fcntl(ready.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE
                != libc::O_WRONLY
        {
            return Err(invalid());
        }
        let server = RecoveryServer::adopt(
            self.recovery,
            &self.boot,
            unsafe { OwnedFd::from_raw_fd(90) },
            unsafe { File::from_raw_fd(89) },
        )?
        .with_auxiliary(
            self.metrics.then(|| unsafe { File::from_raw_fd(87) }),
            self.pressure.then(|| unsafe { File::from_raw_fd(88) }),
        )?
        .with_broker_grants(Arc::new(grants))?;
        Ok(PreparedBrokerRecovery {
            boot: self.boot,
            policies: self.policies,
            vmm,
            ready,
            server,
        })
    }
}

impl PreparedBrokerRecovery {
    /// Publish readiness after the caller installs the checked final policy. Only then
    /// enter the authenticated service loop. The readiness pipe is never a liveness lease.
    pub fn serve(self, installed_final: [u8; 32]) -> io::Result<()> {
        use std::io::Write;
        if installed_final != self.policies[1] {
            return Err(invalid());
        }
        let mut ready = self.ready;
        let mut receipt = Vec::from(*b"MSBBRD01");
        receipt.extend_from_slice(&self.boot);
        for policy in self.policies {
            receipt.extend_from_slice(&policy);
        }
        ready.write_all(&receipt)?;
        drop(ready);
        self.server.serve_broker(&self.vmm)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid broker recovery bootstrap",
    )
}
