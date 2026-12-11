//! Shared publisher for final network policy decisions.

use std::net::SocketAddr;

use microsandbox_types::Direction;
use microsandbox_types::network_event::{
    NetworkEventKind, NetworkEventOutcome, NetworkEventRecord, TARGET,
};

use crate::policy::Protocol;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn enabled() -> bool {
    tracing::enabled!(target: TARGET, tracing::Level::DEBUG)
}

pub(crate) fn emit(build: impl FnOnce() -> NetworkEventRecord) {
    if enabled()
        && let Ok(record) = serde_json::to_string(&build())
    {
        tracing::debug!(target: TARGET, "{record}");
    }
}

pub(crate) fn dns(name: &str, protocol: &'static str, denied_reason: Option<&'static str>) {
    emit(|| {
        let mut record = NetworkEventRecord::new(
            NetworkEventKind::Dns,
            outcome(denied_reason),
            name.to_owned(),
            Direction::Egress,
            protocol,
        );

        record.reason = denied_reason.map(str::to_owned);
        record
    });
}

pub(crate) fn connection(
    dst: SocketAddr,
    protocol: Protocol,
    hostname: Option<&str>,
    denied_reason: Option<&'static str>,
) {
    emit(|| {
        let mut record = NetworkEventRecord::new(
            NetworkEventKind::Connection,
            outcome(denied_reason),
            match hostname {
                Some(hostname) => format!("{hostname}:{}", dst.port()),
                None if dst.port() == 0 => dst.ip().to_string(),
                None => dst.to_string(),
            },
            Direction::Egress,
            protocol_name(protocol),
        );

        record.guest_dst = Some(dst);
        record.reason = denied_reason.map(str::to_owned);
        record
    });
}

pub(crate) fn ingress(peer: SocketAddr, bind_addr: SocketAddr, protocol: Protocol, denied: bool) {
    emit(|| {
        let mut record = NetworkEventRecord::new(
            NetworkEventKind::Connection,
            if denied {
                NetworkEventOutcome::Denied
            } else {
                NetworkEventOutcome::Allowed
            },
            bind_addr.to_string(),
            Direction::Ingress,
            protocol_name(protocol),
        );

        record.peer = Some(peer);
        record.reason = denied.then(|| "ingress_policy".to_owned());
        record
    });
}

fn outcome(denied_reason: Option<&str>) -> NetworkEventOutcome {
    if denied_reason.is_some() {
        NetworkEventOutcome::Denied
    } else {
        NetworkEventOutcome::Allowed
    }
}

fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Icmpv4 => "icmpv4",
        Protocol::Icmpv6 => "icmpv6",
    }
}
