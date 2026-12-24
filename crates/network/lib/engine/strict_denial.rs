//! Host-side diagnostics for connections refused by strict hostname mode.

use std::collections::HashSet;
use std::net::SocketAddr;

use parking_lot::Mutex;

use crate::engine::policy_event::POLICY_EVENTS;
use crate::policy::Protocol;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Policy-event reason shared by every strict hostname refusal.
const REASON: &str = "strict_hostname_policy";

/// Destinations that get their own warning. The guest controls how often and
/// where it connects, so the runtime log must not grow with its attempts.
const MAX_WARNED_DESTINATIONS: usize = 64;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Reports refused TCP connections, warning once per destination.
#[derive(Default)]
pub(crate) struct StrictDenials {
    warned: Mutex<HashSet<(String, u16)>>,
}

/// Why the request authority could not be inspected.
#[derive(Clone, Copy)]
pub(crate) enum StrictDenialCause {
    /// TLS on a port without interception.
    TlsNotIntercepted,
    /// TLS to a host configured to bypass interception.
    TlsBypassed,
    /// A protocol other than TLS or HTTP.
    NotHttp,
}

/// How prominently one refusal is logged.
#[derive(Debug, PartialEq, Eq)]
enum Notice {
    Warn,
    WarnAndSuppressLater,
    Repeat,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl StrictDenials {
    /// Publish the policy event and log the refusal with its remedy.
    pub(crate) fn report(&self, dst: SocketAddr, hostname: Option<&str>, cause: StrictDenialCause) {
        POLICY_EVENTS.connection(dst, Protocol::Tcp, hostname, Some(REASON));

        let notice = self.notice(dst, hostname);
        if notice == Notice::Repeat {
            tracing::debug!(
                sni = hostname,
                %dst,
                reason = REASON,
                "connection blocked by strict hostname mode",
            );
            return;
        }

        tracing::warn!(
            sni = hostname,
            %dst,
            reason = REASON,
            hint = cause.hint(),
            "connection blocked by strict hostname mode",
        );
        if notice == Notice::WarnAndSuppressLater {
            tracing::warn!(
                limit = MAX_WARNED_DESTINATIONS,
                "further strict hostname refusals are logged at debug level; record network events to see all of them",
            );
        }
    }

    fn notice(&self, dst: SocketAddr, hostname: Option<&str>) -> Notice {
        let host = hostname.map_or_else(|| dst.ip().to_string(), str::to_ascii_lowercase);
        let mut warned = self.warned.lock();
        if warned.len() >= MAX_WARNED_DESTINATIONS || !warned.insert((host, dst.port())) {
            return Notice::Repeat;
        }

        if warned.len() == MAX_WARNED_DESTINATIONS {
            Notice::WarnAndSuppressLater
        } else {
            Notice::Warn
        }
    }
}

impl StrictDenialCause {
    /// Classify a first flight that is not inspectable HTTP.
    pub(crate) fn from_first_flight(sni: Option<&str>, first_flight: &[u8]) -> Self {
        if sni.is_some() || first_flight.first() == Some(&0x16) {
            Self::TlsNotIntercepted
        } else {
            Self::NotHttp
        }
    }

    /// Rules are first-match, so an address rule only helps ahead of the
    /// hostname rule that would otherwise decide the connection.
    fn hint(self) -> &'static str {
        match self {
            Self::TlsNotIntercepted => {
                "only a hostname rule allows this TLS connection; enable TLS interception for its port, allow its address before the hostname rule, or disable strict hostname mode"
            }
            Self::TlsBypassed => {
                "only a hostname rule allows this host, and it bypasses TLS interception; remove the bypass, allow its address before the hostname rule, or disable strict hostname mode"
            }
            Self::NotHttp => {
                "only a hostname rule allows this connection, and it is not HTTP; allow its address before the hostname rule, or disable strict hostname mode"
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_are_warned_about_once_up_to_the_limit() {
        let denials = StrictDenials::default();
        let https: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let other_address: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let other_port: SocketAddr = "192.0.2.1:8443".parse().unwrap();

        assert_eq!(denials.notice(https, Some("a.example")), Notice::Warn);
        assert_eq!(
            denials.notice(other_address, Some("A.example")),
            Notice::Repeat
        );
        assert_eq!(denials.notice(other_port, Some("a.example")), Notice::Warn);
        assert_eq!(denials.notice(https, None), Notice::Warn);

        for index in 3..MAX_WARNED_DESTINATIONS - 1 {
            let host = format!("host{index}.example");
            assert_eq!(denials.notice(https, Some(&host)), Notice::Warn);
        }
        assert_eq!(
            denials.notice(https, Some("last.example")),
            Notice::WarnAndSuppressLater
        );
        assert_eq!(denials.notice(https, Some("later.example")), Notice::Repeat);
        assert_eq!(denials.warned.lock().len(), MAX_WARNED_DESTINATIONS);
    }
}
