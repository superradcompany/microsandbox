//! One bounded, connected broker-to-runtime capability channel. Runtime replies are bytes only.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::branch_grant::{BranchGrantDescriptor, BranchGrantObject, BranchGrantStore};
use super::handle_recovery::{receive, send};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Jailed VMM only. Slot 82 is its KVM device; neither endpoint may displace that device.
/// This is a destination in the child, not the transient descriptor number in the launcher.
pub const GRANT_FD: i32 = 101;
const MAX_PACKET: usize = 4096;
const ACK_BYTES: usize = 24;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(1);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantPacket {
    generation: u32,
    boot: [u8; 16],
    transaction: u64,
    revoke: bool,
    descriptor: BranchGrantDescriptor,
}

struct SenderState {
    channel: OwnedFd,
    next: u64,
}

/// Broker-only sender. The only exported descriptor is the host-authenticated bounded RAM grant.
pub struct BrokerGrantSender {
    boot: [u8; 16],
    state: Mutex<SenderState>,
}

/// Own the runtime receiver thread and an interrupt handle; dropping it cannot leak a worker.
pub struct BrokerGrantReceiver {
    interrupt: OwnedFd,
    worker: Option<std::thread::JoinHandle<()>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl BrokerGrantSender {
    /// Adopt the host-created endpoint of the exact private socket pair.
    pub fn adopt(channel: OwnedFd, boot: [u8; 16]) -> io::Result<Self> {
        validate_channel(&channel)?;
        super::handle_recovery::set_timeout(&channel)?;
        if boot == [0; 16] {
            return Err(invalid());
        }
        Ok(Self {
            boot,
            state: Mutex::new(SenderState { channel, next: 1 }),
        })
    }

    /// Forward authenticated metadata without installing runtime directory authority locally.
    pub fn exchange(
        &self,
        descriptor: BranchGrantDescriptor,
        memory: Option<File>,
        revoke: bool,
    ) -> io::Result<()> {
        descriptor.validate(&format!("boot_{}", hex::encode(self.boot)))?;
        if memory.is_some() != (!revoke && descriptor.memory.is_some()) {
            return Err(invalid());
        }
        if let Some(file) = &memory {
            let expected = descriptor.memory.as_ref().ok_or_else(invalid)?;
            if BranchGrantObject::from_file(file)? != *expected {
                return Err(invalid());
            }
            super::memory_handoff::validate_bounded(file, expected.length)?;
        }
        let mut state = self.state.lock().map_err(|_| invalid())?;
        let transaction = state.next;
        state.next = state.next.checked_add(1).ok_or_else(invalid)?;
        let bytes = microsandbox_protocol::wire::encode(&GrantPacket {
            generation: 1,
            boot: self.boot,
            transaction,
            revoke,
            descriptor,
        })
        .map_err(|_| invalid())?;
        if bytes.len() > MAX_PACKET {
            return Err(invalid());
        }
        let deadline = Instant::now() + EXCHANGE_TIMEOUT;
        wait(&state.channel, libc::POLLOUT, deadline)?;
        // sendmsg is broker-only. The receiving VM's final policy denies this syscall entirely.
        send(
            &state.channel,
            &bytes,
            memory.as_ref().map(AsRawFd::as_raw_fd),
        )?;
        for _ in 0..256 {
            wait(&state.channel, libc::POLLIN, deadline)?;
            let response = receive(&state.channel)?;
            if !response.descriptors.is_empty()
                || response.bytes.len() != ACK_BYTES
                || &response.bytes[..8] != b"MSBGA001"
                || response.bytes[17..] != [0; 7]
            {
                return Err(invalid());
            }
            let observed = u64::from_le_bytes(response.bytes[8..16].try_into().unwrap());
            if observed < transaction {
                continue;
            } // ACK-lost retry drains its older completion.
            if observed != transaction || response.bytes[16] > 1 {
                return Err(invalid());
            }
            return if response.bytes[16] == 0 {
                Ok(())
            } else {
                Err(invalid())
            };
        }
        Err(invalid())
    }
}

impl BrokerGrantReceiver {
    /// Start only after the jailed runtime's final no-export seccomp policy is installed.
    pub fn start(
        channel: OwnedFd,
        boot: [u8; 16],
        grants: Arc<BranchGrantStore>,
    ) -> io::Result<Self> {
        validate_channel(&channel)?;
        if boot == [0; 16] {
            return Err(invalid());
        }
        let interrupt = channel.try_clone()?;
        let worker = std::thread::Builder::new()
            .name("msb-broker-grants".into())
            .spawn(move || {
                while let Ok(mut message) = receive(&channel) {
                    let packet: GrantPacket =
                        match microsandbox_protocol::wire::decode_record(&message.bytes) {
                            Ok(packet) => packet,
                            Err(_) => break,
                        };
                    if packet.generation != 1
                        || packet.boot != boot
                        || packet.transaction == 0
                        || message.descriptors.len()
                            != usize::from(!packet.revoke && packet.descriptor.memory.is_some())
                    {
                        break;
                    }
                    let result = if packet.revoke {
                        grants.revoke(packet.descriptor)
                    } else {
                        grants.install(packet.descriptor, message.descriptors.pop().map(File::from))
                    };
                    let mut ack = [0_u8; ACK_BYTES];
                    ack[..8].copy_from_slice(b"MSBGA001");
                    ack[8..16].copy_from_slice(&packet.transaction.to_le_bytes());
                    ack[16] = u8::from(result.is_err());
                    // Deliberately no ancillary buffer and no sendmsg call anywhere in the VM path.
                    if unsafe {
                        libc::send(
                            channel.as_raw_fd(),
                            ack.as_ptr().cast(),
                            ack.len(),
                            libc::MSG_NOSIGNAL,
                        )
                    } != ack.len() as isize
                    {
                        break;
                    }
                }
            })?;
        Ok(Self {
            interrupt,
            worker: Some(worker),
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for BrokerGrantReceiver {
    fn drop(&mut self) {
        // shutdown interrupts a blocked receive on the same open socket, not a recycled number.
        unsafe { libc::shutdown(self.interrupt.as_raw_fd(), libc::SHUT_RDWR) };
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn validate_channel(channel: &OwnedFd) -> io::Result<()> {
    for (option, expected) in [
        (libc::SO_TYPE, libc::SOCK_SEQPACKET),
        (libc::SO_DOMAIN, libc::AF_UNIX),
        (libc::SO_ACCEPTCONN, 0),
    ] {
        let mut actual = 0_i32;
        let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                channel.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&mut actual as *mut i32).cast(),
                &mut length,
            )
        } != 0
            || actual != expected
            || length as usize != std::mem::size_of::<i32>()
        {
            return Err(invalid());
        }
    }
    let mut peer: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&peer) as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            channel.as_raw_fd(),
            (&mut peer as *mut libc::sockaddr_un).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(invalid());
    }
    if unsafe { libc::fcntl(channel.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn wait(channel: &OwnedFd, events: i16, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "broker grant acknowledgement timed out",
            ));
        }
        let mut poll = libc::pollfd {
            fd: channel.as_raw_fd(),
            events,
            revents: 0,
        };
        let result = unsafe {
            libc::poll(
                &mut poll,
                1,
                remaining.as_millis().max(1).min(i32::MAX as u128) as i32,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result > 0 {
            return Ok(());
        }
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid broker grant exchange")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::os::fd::FromRawFd;

    use super::*;

    fn pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn receiver_shutdown_is_bounded_and_channel_type_is_strict() {
        let root = tempfile::tempdir().unwrap();
        let (broker, runtime) = pair();
        let grants = Arc::new(BranchGrantStore::new([1; 16], root.path().into()).unwrap());
        let receiver = BrokerGrantReceiver::start(runtime, [1; 16], grants).unwrap();
        assert!(BrokerGrantSender::adopt(broker, [1; 16]).is_ok());
        drop(receiver);
        let (stream, _) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(BrokerGrantSender::adopt(stream.into(), [1; 16]).is_err());
    }
}
