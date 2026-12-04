//! Synchronous IP Helper probes, called on the bounded blocking pool.

use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_REQ_TIMED_OUT, IP_SUCCESS, Icmp6CreateFile,
    Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum queued and running probes per relay, shared by both address families.
pub(super) const MAX_IN_FLIGHT: usize = 16;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct IcmpHandle(HANDLE);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl IcmpHandle {
    pub(super) fn open_v4() -> io::Result<Self> {
        // SAFETY: no arguments; a successful handle is owned by this wrapper.
        Self::from_raw(unsafe { IcmpCreateFile() })
    }

    pub(super) fn open_v6() -> io::Result<Self> {
        // SAFETY: same ownership contract as IcmpCreateFile.
        Self::from_raw(unsafe { Icmp6CreateFile() })
    }

    fn from_raw(handle: HANDLE) -> io::Result<Self> {
        if handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        // SAFETY: the synchronous call has finished and this is the only owner.
        unsafe { IcmpCloseHandle(self.0) };
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Return success only for a matching echo reply. IP Helper supplies the wire identifier
/// and sequence number; the relay retains the guest's values for the synthesized frame.
pub(super) fn send_echo(dst: IpAddr, data: &[u8], timeout: Duration) -> io::Result<()> {
    let request_len = u16::try_from(data.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ICMP payload too large"))?;
    let timeout_ms = timeout.as_millis().clamp(1, u128::from(u32::MAX)) as u32;

    // IP Helper needs space for the reply header, data, and an eight-byte ICMP error.
    // IPv6 additionally requires space for IO_STATUS_BLOCK. Machine words align both headers.
    let header_len = match dst {
        IpAddr::V4(_) => size_of::<ICMP_ECHO_REPLY>(),
        IpAddr::V6(_) => size_of::<ICMPV6_ECHO_REPLY_LH>(),
    };
    let capacity = header_len + data.len() + 8 + size_of::<IO_STATUS_BLOCK>();
    let mut storage = vec![0usize; capacity.div_ceil(size_of::<usize>())];
    let buffer = storage.as_mut_ptr().cast();
    let (status, sender, offset, len) = match dst {
        IpAddr::V4(ip) => {
            let handle = IcmpHandle::open_v4()?;
            // SAFETY: null event and APC select synchronous I/O. All pointers and the
            // handle stay live until return; capacity is bounded by a u16-sized payload.
            let count = unsafe {
                IcmpSendEcho2(
                    handle.0,
                    null_mut(),
                    None,
                    null(),
                    u32::from_ne_bytes(ip.octets()),
                    data.as_ptr().cast(),
                    request_len,
                    null(),
                    buffer,
                    capacity as u32,
                    timeout_ms,
                )
            };
            check_count(count)?;
            // SAFETY: a nonzero count supplies at least one aligned reply header.
            let reply = unsafe { &*buffer.cast::<ICMP_ECHO_REPLY>() };
            let sender = IpAddr::from(reply.Address.to_ne_bytes());
            let len = usize::from(reply.DataSize);
            // Bound the native data pointer to our allocation before reading any payload.
            // For empty replies the pointer is immaterial and can be NULL.
            let offset = if len == 0 {
                0
            } else {
                reply.Data.addr().wrapping_sub(buffer.addr())
            };
            (reply.Status, sender, offset, len)
        }
        IpAddr::V6(ip) => {
            let handle = IcmpHandle::open_v6()?;
            let source = sockaddr_v6(Ipv6Addr::UNSPECIFIED);
            let destination = sockaddr_v6(ip);
            // SAFETY: the address structures, handle and buffers outlive the synchronous call.
            let count = unsafe {
                Icmp6SendEcho2(
                    handle.0,
                    null_mut(),
                    None,
                    null(),
                    &source,
                    &destination,
                    data.as_ptr().cast(),
                    request_len,
                    null(),
                    buffer,
                    capacity as u32,
                    timeout_ms,
                )
            };
            check_count(count)?;
            // SAFETY: a nonzero count supplies an ICMPV6_ECHO_REPLY followed by its data.
            let reply = unsafe { &*buffer.cast::<ICMPV6_ECHO_REPLY_LH>() };
            let segments = reply.Address.sin6_addr.map(u16::from_be);
            (
                reply.Status,
                IpAddr::V6(segments.into()),
                header_len,
                data.len(),
            )
        }
    };
    if status != IP_SUCCESS {
        return Err(status_error(status));
    }
    // SAFETY: storage is initialized, remains live and contains at least capacity bytes.
    let bytes = unsafe { std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), capacity) };
    if sender != dst || bytes.get(offset..).and_then(|tail| tail.get(..len)) != Some(data) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mismatched ICMP echo reply",
        ));
    }
    Ok(())
}

fn sockaddr_v6(ip: Ipv6Addr) -> SOCKADDR_IN6 {
    SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 { Byte: ip.octets() },
        },
        ..Default::default()
    }
}

fn check_count(count: u32) -> io::Result<()> {
    if count == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(IP_REQ_TIMED_OUT as i32) {
            return Err(status_error(IP_REQ_TIMED_OUT));
        }
        return Err(error);
    }
    Ok(())
}

fn status_error(status: u32) -> io::Error {
    if status == IP_REQ_TIMED_OUT {
        io::Error::new(io::ErrorKind::TimedOut, "ICMP echo timed out")
    } else {
        io::Error::from_raw_os_error(status as i32)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn native_loopback_echo_preserves_payload_for_both_families() {
        let targets = [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        std::thread::scope(|scope| {
            for dst in targets {
                for payload in [vec![], vec![0, 255, 2, 0, 17], vec![0x5a; 1400]] {
                    scope.spawn(move || {
                        send_echo(dst, &payload, Duration::from_secs(2))
                            .unwrap_or_else(|e| panic!("{dst}, {} bytes: {e}", payload.len()));
                    });
                }
            }
        });
    }

    #[test]
    fn unspecified_destinations_do_not_produce_echo_replies() {
        for dst in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ] {
            assert!(
                send_echo(dst, b"no destination", Duration::from_millis(250)).is_err(),
                "{dst}"
            );
        }
    }

    #[test]
    #[ignore = "set MSB_TEST_ICMP_TIMEOUT_TARGET to a controlled host that silently drops echo"]
    fn native_timeout_is_reported_and_the_next_probe_succeeds() {
        let target = std::env::var("MSB_TEST_ICMP_TIMEOUT_TARGET")
            .unwrap()
            .parse()
            .unwrap();
        let error = send_echo(target, b"timeout", Duration::from_millis(250)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
        send_echo(
            Ipv4Addr::LOCALHOST.into(),
            b"next probe",
            Duration::from_secs(2),
        )
        .unwrap();
    }
}
