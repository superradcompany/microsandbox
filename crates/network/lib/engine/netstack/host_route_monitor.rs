//! Portable host route monitoring for outbound connection resets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Weak;
use std::time::Duration;

use if_addrs::{IfAddr, Interface, get_if_addrs};
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::netstack::shared::SharedState;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Interval between host route probes.
pub(crate) const HOST_ROUTE_POLL_INTERVAL: Duration = Duration::from_secs(1);

const IPV4_TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
const IPV6_TARGET: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
    443,
);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Source address and interface names selected for each host address family.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HostRouteFingerprint {
    pub(crate) ipv4: Option<RouteSource>,
    pub(crate) ipv6: Option<RouteSource>,
}

/// Source address used to reach an external target and the interfaces owning it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RouteSource {
    pub(crate) source: IpAddr,
    pub(crate) interfaces: Vec<String>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Spawn the host route monitor on `runtime`.
pub(crate) fn spawn_host_route_monitor(
    shared: Weak<SharedState>,
    runtime: &tokio::runtime::Handle,
) {
    runtime.spawn(run_host_route_monitor(
        shared,
        HOST_ROUTE_POLL_INTERVAL,
        probe_host_route_fingerprint,
    ));
}

/// Probe once for a baseline, then notify `SharedState` whenever the fingerprint changes.
pub(crate) async fn run_host_route_monitor<F>(
    shared: Weak<SharedState>,
    interval: Duration,
    mut probe: F,
) where
    F: FnMut() -> Option<HostRouteFingerprint>,
{
    let mut previous = probe();
    let mut ticker = interval_at(Instant::now() + interval, interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        ticker.tick().await;
        let Some(shared) = shared.upgrade() else {
            break;
        };

        let Some(current) = probe() else {
            continue;
        };
        match previous {
            Some(prev) if prev != current => {
                tracing::info!(
                    old = ?prev,
                    new = ?current,
                    "host route changed; resetting outbound connections"
                );
                shared.notify_host_network_changed();
                previous = Some(current);
            }
            Some(_) => {}
            None => previous = Some(current),
        }
    }
}

/// Probe the host default route for IPv4 and IPv6 without sending packets.
/// Returns `None` when interface enumeration fails, so the tick is skipped.
fn probe_host_route_fingerprint() -> Option<HostRouteFingerprint> {
    let interfaces = get_if_addrs().ok()?;
    Some(HostRouteFingerprint {
        ipv4: probe_source(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IPV4_TARGET,
            &interfaces,
        ),
        ipv6: probe_source(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            IPV6_TARGET,
            &interfaces,
        ),
    })
}

fn probe_source(
    bind_addr: SocketAddr,
    target: SocketAddr,
    interfaces: &[Interface],
) -> Option<RouteSource> {
    let socket = UdpSocket::bind(bind_addr).ok()?;
    socket.connect(target).ok()?;
    let source = socket.local_addr().ok()?.ip();
    if source.is_unspecified() {
        return None;
    }

    let mut names: Vec<String> = interfaces
        .iter()
        .filter(|interface| match (source, &interface.addr) {
            (IpAddr::V4(source), IfAddr::V4(addr)) => addr.ip == source,
            (IpAddr::V6(source), IfAddr::V6(addr)) => addr.ip == source,
            _ => false,
        })
        .map(|interface| interface.name.clone())
        .collect();
    names.sort();
    names.dedup();

    Some(RouteSource {
        source,
        interfaces: names,
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use super::*;
    use tokio::time::advance;

    fn ipv4(addr: &str) -> IpAddr {
        addr.parse().unwrap()
    }

    fn ipv6(addr: &str) -> IpAddr {
        addr.parse().unwrap()
    }

    fn route_source(source: IpAddr, interfaces: &[&str]) -> RouteSource {
        RouteSource {
            source,
            interfaces: interfaces.iter().map(|name| (*name).to_string()).collect(),
        }
    }

    fn fp(ipv4: Option<(IpAddr, Vec<&str>)>) -> HostRouteFingerprint {
        HostRouteFingerprint {
            ipv4: ipv4.map(|(source, interfaces)| route_source(source, &interfaces)),
            ipv6: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stable_fingerprint_does_not_notify_and_change_advances() {
        let shared = Arc::new(SharedState::new(4));
        let probes = Arc::new(Mutex::new(VecDeque::from([
            Some(fp(Some((ipv4("192.0.2.10"), vec!["eth0"])))),
            Some(fp(Some((ipv4("192.0.2.10"), vec!["eth0"])))),
            Some(fp(Some((ipv4("192.0.2.20"), vec!["wlan0"])))),
            Some(fp(None)),
        ])));
        let probe_values = probes.clone();
        let task = tokio::spawn(run_host_route_monitor(
            Arc::downgrade(&shared),
            Duration::from_secs(1),
            move || probe_values.lock().unwrap().pop_front().unwrap(),
        ));
        tokio::task::yield_now().await; // consumes baseline
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await; // equal tick
        assert_eq!(shared.host_network_generation(), 0);
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await; // changed tick
        assert_eq!(shared.host_network_generation(), 1);
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await; // no-route tick
        assert_eq!(shared.host_network_generation(), 2);
        drop(shared);
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn interface_change_and_ipv6_transition_notify() {
        let shared = Arc::new(SharedState::new(4));
        let baseline = HostRouteFingerprint {
            ipv4: Some(route_source(ipv4("192.0.2.10"), &["eth0"])),
            ipv6: None,
        };
        let interface_changed = HostRouteFingerprint {
            ipv4: Some(route_source(ipv4("192.0.2.10"), &["wlan0"])),
            ipv6: None,
        };
        let ipv6_added = HostRouteFingerprint {
            ipv4: interface_changed.ipv4.clone(),
            ipv6: Some(route_source(ipv6("2001:db8::10"), &["eth0"])),
        };
        let probes = Arc::new(Mutex::new(VecDeque::from([
            Some(baseline),
            Some(interface_changed),
            Some(ipv6_added),
        ])));
        let probe_values = probes.clone();
        let task = tokio::spawn(run_host_route_monitor(
            Arc::downgrade(&shared),
            Duration::from_secs(1),
            move || probe_values.lock().unwrap().pop_front().unwrap(),
        ));
        tokio::task::yield_now().await; // baseline
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await; // interface name changed only
        assert_eq!(shared.host_network_generation(), 1);
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await; // IPv6 route added
        assert_eq!(shared.host_network_generation(), 2);
        drop(shared);
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn failed_probe_skips_tick_and_preserves_fingerprint() {
        let shared = Arc::new(SharedState::new(4));
        let baseline = fp(Some((ipv4("192.0.2.10"), vec!["eth0"])));
        let changed = fp(Some((ipv4("192.0.2.20"), vec!["wlan0"])));
        let probes = Arc::new(Mutex::new(VecDeque::from([
            Some(baseline.clone()),
            None,
            Some(baseline),
            Some(changed),
        ])));
        let probe_values = probes.clone();
        let task = tokio::spawn(run_host_route_monitor(
            Arc::downgrade(&shared),
            Duration::from_secs(1),
            move || probe_values.lock().unwrap().pop_front().unwrap(),
        ));
        tokio::task::yield_now().await; // baseline
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await; // failed probe skipped
        assert_eq!(shared.host_network_generation(), 0);
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await; // same fingerprint preserved
        assert_eq!(shared.host_network_generation(), 0);
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await; // changed fingerprint
        assert_eq!(shared.host_network_generation(), 1);
        drop(shared);
        task.abort();
    }
}
