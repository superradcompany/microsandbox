//! Shared publisher for final network policy decisions.

use std::net::SocketAddr;
use std::sync::OnceLock;

use microsandbox_types::Direction;
use microsandbox_types::network_event::{
    NetworkEventFilter, NetworkEventKind, NetworkEventOutcome, NetworkEventRecord, TARGET,
};
use serde::Serialize;

use crate::policy::Protocol;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Policy-event publisher for the run owned by this runtime process.
#[doc(hidden)]
pub static POLICY_EVENTS: PolicyEventPublisher = PolicyEventPublisher {
    run_id: OnceLock::new(),
    sink: OnceLock::new(),
    filters: OnceLock::new(),
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Publishes network decisions and optionally records them in the VM run's journal.
#[doc(hidden)]
pub struct PolicyEventPublisher {
    run_id: OnceLock<i32>,
    sink: OnceLock<Box<PolicyEventSink>>,
    filters: OnceLock<Vec<NetworkEventFilter>>,
}

type PolicyEventSink = dyn Fn(&NetworkEventRecord) -> bool + Send + Sync;

#[derive(Serialize)]
struct TracedRecord<'a> {
    #[serde(flatten)]
    record: &'a NetworkEventRecord,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    journaled: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PolicyEventPublisher {
    /// Set the recording filters for this runtime process before publishing events.
    #[cfg(feature = "engine")]
    #[doc(hidden)]
    pub fn set_filters(&self, filters: Vec<NetworkEventFilter>) {
        let _ = self.filters.set(filters);
    }

    /// Attribute events to the single VM run owned by the runtime subprocess.
    #[cfg(feature = "engine")]
    #[doc(hidden)]
    pub fn set_run_id(&self, run_id: i32) {
        let _ = self.run_id.set(run_id);
    }

    /// Install a nonblocking host sink before the VM starts producing events.
    /// It returns whether it accepted responsibility for recording and tracing.
    #[cfg(feature = "engine")]
    #[doc(hidden)]
    pub fn set_sink(&self, sink: impl Fn(&NetworkEventRecord) -> bool + Send + Sync + 'static) {
        let _ = self.sink.set(Box::new(sink));
    }

    /// Whether the current subscriber enables the policy event target.
    pub fn enabled(&self) -> bool {
        tracing::enabled!(target: TARGET, tracing::Level::DEBUG)
    }

    pub(crate) fn explicitly_records_secret(&self, outcome: NetworkEventOutcome) -> bool {
        self.enabled()
            && self.filters.get().is_some_and(|filters| {
                filters.iter().any(|filter| {
                    filter.matches_decision(NetworkEventKind::Secret, outcome, Direction::Egress)
                })
            })
    }

    pub(crate) fn emit(&self, build: impl FnOnce() -> NetworkEventRecord) {
        if !self.enabled() {
            return;
        }
        let mut record = build();
        if let Some(filters) = self.filters.get()
            && !filters.iter().any(|filter| filter.matches(&record))
        {
            return;
        }
        record.run_id = self.run_id.get().copied();
        if !self.sink.get().is_some_and(|sink| sink(&record)) {
            self.trace(&record, false);
        }
    }

    /// Publish the targeted log copy after the host journal write or fallback.
    #[doc(hidden)]
    pub fn trace(&self, record: &NetworkEventRecord, journaled: bool) {
        let Ok(record) = serde_json::to_string(&TracedRecord { record, journaled }) else {
            return;
        };
        tracing::debug!(target: TARGET, "{record}");
    }

    #[cfg(feature = "engine")]
    pub(crate) fn dns(
        &self,
        name: &str,
        protocol: &'static str,
        denied_reason: Option<&'static str>,
    ) {
        self.emit(|| {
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
        &self,
        dst: SocketAddr,
        protocol: Protocol,
        hostname: Option<&str>,
        denied_reason: Option<&'static str>,
    ) {
        self.emit(|| {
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

    #[cfg(feature = "engine")]
    pub(crate) fn ingress(
        &self,
        peer: SocketAddr,
        bind_addr: SocketAddr,
        protocol: Protocol,
        denied: bool,
    ) {
        self.emit(|| {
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
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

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
