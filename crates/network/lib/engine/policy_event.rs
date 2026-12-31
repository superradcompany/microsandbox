//! Shared publisher for final network policy decisions.

use std::net::SocketAddr;
use std::sync::Arc;

use microsandbox_types::Direction;
use microsandbox_types::network_event::{
    NetworkEventFilter, NetworkEventKind, NetworkEventOutcome, NetworkEventRecord,
};

use crate::policy::Protocol;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Publishes network decisions to the recorder owned by one VM.
#[derive(Clone, Default)]
pub struct PolicyEventPublisher {
    run_id: Option<i32>,
    sink: Option<Arc<PolicyEventSink>>,
    filters: Arc<[NetworkEventFilter]>,
}

type PolicyEventSink = dyn Fn(&NetworkEventRecord) + Send + Sync;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PolicyEventPublisher {
    /// Bind the run identity, selection, and nonblocking recorder before networking starts.
    pub fn new(
        run_id: i32,
        filters: Vec<NetworkEventFilter>,
        sink: impl Fn(&NetworkEventRecord) + Send + Sync + 'static,
    ) -> Self {
        Self {
            run_id: Some(run_id),
            filters: filters.into(),
            sink: Some(Arc::new(sink)),
        }
    }

    pub(crate) fn explicitly_records_secret(&self, outcome: NetworkEventOutcome) -> bool {
        self.filters.iter().any(|filter| {
            filter.matches_decision(NetworkEventKind::Secret, outcome, Direction::Egress)
        })
    }

    pub(crate) fn emit(&self, build: impl FnOnce() -> NetworkEventRecord) {
        let Some(sink) = &self.sink else {
            return;
        };
        let mut record = build();
        if !self.filters.iter().any(|filter| filter.matches(&record)) {
            return;
        }

        record.run_id = self.run_id;
        sink(&record);
    }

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
