//! Shared publisher for final network policy decisions.

use std::io;
use std::net::SocketAddr;
use std::sync::OnceLock;

use microsandbox_types::Direction;
use microsandbox_types::network_event::{
    NetworkEventKind, NetworkEventOutcome, NetworkEventRecord, TARGET,
};
use serde::Serialize;

use crate::policy::Protocol;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

static VM_PROCESS_RUN_ID: OnceLock<i32> = OnceLock::new();
static VM_PROCESS_SINK: OnceLock<Box<PolicyEventSink>> = OnceLock::new();

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

type PolicyEventSink = dyn Fn(&NetworkEventRecord) -> io::Result<()> + Send + Sync;

#[derive(Serialize)]
struct TracedRecord<'a> {
    #[serde(flatten)]
    record: &'a NetworkEventRecord,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    journaled: bool,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Attribute events to the single VM run owned by the runtime subprocess.
#[doc(hidden)]
pub fn set_vm_process_run_id(run_id: i32) {
    let _ = VM_PROCESS_RUN_ID.set(run_id);
}

/// Install the host sink before the VM starts producing policy events.
#[doc(hidden)]
pub fn set_vm_process_policy_event_sink(
    sink: impl Fn(&NetworkEventRecord) -> io::Result<()> + Send + Sync + 'static,
) {
    let _ = VM_PROCESS_SINK.set(Box::new(sink));
}

/// Whether the runtime enabled the dedicated tracing target.
#[doc(hidden)]
pub fn policy_event_capture_enabled() -> bool {
    enabled()
}

pub(crate) fn enabled() -> bool {
    tracing::enabled!(target: TARGET, tracing::Level::DEBUG)
}

pub(crate) fn emit(build: impl FnOnce() -> NetworkEventRecord) {
    if enabled() {
        let mut record = build();
        record.run_id = VM_PROCESS_RUN_ID.get().copied();
        let journaled = VM_PROCESS_SINK
            .get()
            .is_some_and(|sink| match sink(&record) {
                Ok(()) => true,
                Err(error) => {
                    tracing::error!(%error, "failed to persist sandbox policy event");
                    false
                }
            });
        let Ok(record) = serde_json::to_string(&TracedRecord {
            record: &record,
            journaled,
        }) else {
            return;
        };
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
