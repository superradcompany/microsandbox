//! Portable host route monitoring for outbound connection resets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Weak;
use std::time::Duration;

use if_addrs::{IfAddr, Interface, get_if_addrs};
use tokio::runtime::Handle;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::netstack::shared::SharedState;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Interval between host route probes.
#[cfg_attr(test, allow(dead_code))]
pub(crate) const HOST_ROUTE_POLL_INTERVAL: Duration = Duration::from_secs(1);

#[cfg_attr(test, allow(dead_code))]
const IPV4_TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
#[cfg_attr(test, allow(dead_code))]
const IPV6_TARGET: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
    443,
);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Source address, owning interface names, and default-route next hop selected
/// for each host address family.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HostRouteFingerprint {
    pub(crate) ipv4: Option<RouteSource>,
    pub(crate) ipv6: Option<RouteSource>,
}

/// Source address, interfaces owning it, and selected next hop for an external target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RouteSource {
    pub(crate) source: IpAddr,
    pub(crate) interfaces: Vec<String>,
    pub(crate) next_hop: Option<IpAddr>,
}

/// Result of probing the selected default-route next hop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NextHopProbe {
    /// Probe succeeded; `None` means no default route or gateway exists.
    Known(Option<IpAddr>),
    /// The lookup failed or is unavailable; preserve the last known next hop.
    Unavailable,
}

/// Last known default-route next hop per address family, retained across
/// transient probe failures.
#[derive(Debug, Default)]
struct NextHopCache {
    ipv4: Option<IpAddr>,
    ipv6: Option<IpAddr>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Spawn the host route monitor on `runtime`.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn spawn_host_route_monitor(shared: Weak<SharedState>, runtime: &Handle) {
    let mut next_hops = NextHopCache::default();
    runtime.spawn(run_host_route_monitor(
        shared,
        HOST_ROUTE_POLL_INTERVAL,
        move || probe_host_route_fingerprint(&mut next_hops),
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
/// Next-hop lookup failures preserve the last known next hop for that family.
#[cfg_attr(test, allow(dead_code))]
fn probe_host_route_fingerprint(next_hops: &mut NextHopCache) -> Option<HostRouteFingerprint> {
    let interfaces = get_if_addrs().ok()?;
    let NextHopCache { ipv4, ipv6 } = next_hops;
    Some(HostRouteFingerprint {
        ipv4: probe_source(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IPV4_TARGET,
            &interfaces,
            ipv4,
        ),
        ipv6: probe_source(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            IPV6_TARGET,
            &interfaces,
            ipv6,
        ),
    })
}

#[cfg_attr(test, allow(dead_code))]
fn probe_source(
    bind_addr: SocketAddr,
    target: SocketAddr,
    interfaces: &[Interface],
    next_hop_cache: &mut Option<IpAddr>,
) -> Option<RouteSource> {
    let socket = UdpSocket::bind(bind_addr).ok()?;
    socket.connect(target).ok()?;
    let source = socket.local_addr().ok()?.ip();
    if source.is_unspecified() {
        return None;
    }

    let mut names = Vec::new();
    let mut interface_index = None;
    for interface in interfaces {
        let matches = match (source, &interface.addr) {
            (IpAddr::V4(source), IfAddr::V4(addr)) => addr.ip == source,
            (IpAddr::V6(source), IfAddr::V6(addr)) => addr.ip == source,
            _ => false,
        };
        if !matches {
            continue;
        }
        names.push(interface.name.clone());
        if interface_index.is_none() {
            interface_index = interface.index.filter(|index| *index != 0);
        }
    }
    names.sort();
    names.dedup();

    let next_hop = record_next_hop(
        next_hop_cache,
        default_route_next_hop(target.ip(), &names, interface_index),
    );
    Some(RouteSource {
        source,
        interfaces: names,
        next_hop,
    })
}

fn record_next_hop(cache: &mut Option<IpAddr>, probe: NextHopProbe) -> Option<IpAddr> {
    match probe {
        NextHopProbe::Known(next_hop) => {
            *cache = next_hop;
            next_hop
        }
        NextHopProbe::Unavailable => *cache,
    }
}

#[cfg_attr(test, allow(dead_code))]
fn default_route_next_hop(
    target: IpAddr,
    interface_names: &[String],
    interface_index: Option<u32>,
) -> NextHopProbe {
    #[cfg(target_os = "linux")]
    {
        linux::default_route_next_hop(target, interface_names, interface_index)
    }
    #[cfg(target_os = "macos")]
    {
        macos::default_route_next_hop(target, interface_names, interface_index)
    }
    #[cfg(target_os = "windows")]
    {
        windows::default_route_next_hop(target, interface_names, interface_index)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (target, interface_names, interface_index);
        NextHopProbe::Known(None)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use tokio::spawn;
    use tokio::task::yield_now;
    use tokio::time::advance;

    #[cfg(target_os = "linux")]
    use super::linux::{parse_ipv4_default_gateway, parse_ipv6_default_gateway};
    use super::*;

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
            next_hop: None,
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
        let task = spawn(run_host_route_monitor(
            Arc::downgrade(&shared),
            Duration::from_secs(1),
            move || probe_values.lock().unwrap().pop_front().unwrap(),
        ));
        yield_now().await; // consumes baseline
        advance(Duration::from_secs(1)).await;
        yield_now().await; // equal tick
        assert_eq!(shared.host_network_generation(), 0);
        advance(Duration::from_secs(1)).await;
        yield_now().await; // changed tick
        assert_eq!(shared.host_network_generation(), 1);
        advance(Duration::from_secs(1)).await;
        yield_now().await; // no-route tick
        assert_eq!(shared.host_network_generation(), 2);
        drop(shared);
        advance(Duration::from_secs(1)).await;
        yield_now().await;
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
        let task = spawn(run_host_route_monitor(
            Arc::downgrade(&shared),
            Duration::from_secs(1),
            move || probe_values.lock().unwrap().pop_front().unwrap(),
        ));
        yield_now().await; // baseline
        advance(Duration::from_secs(1)).await;
        yield_now().await; // interface name changed only
        assert_eq!(shared.host_network_generation(), 1);
        advance(Duration::from_secs(1)).await;
        yield_now().await; // IPv6 route added
        assert_eq!(shared.host_network_generation(), 2);
        drop(shared);
        advance(Duration::from_secs(1)).await;
        yield_now().await;
        assert!(task.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn next_hop_change_notifies() {
        let shared = Arc::new(SharedState::new(4));
        let source = route_source(ipv4("192.0.2.10"), &["eth0"]);
        let baseline = HostRouteFingerprint {
            ipv4: Some(RouteSource {
                next_hop: Some(ipv4("192.168.1.1")),
                ..source.clone()
            }),
            ipv6: None,
        };
        let changed = HostRouteFingerprint {
            ipv4: Some(RouteSource {
                next_hop: Some(ipv4("192.168.1.254")),
                ..source
            }),
            ipv6: None,
        };
        assert_ne!(baseline, changed);

        let probes = Arc::new(Mutex::new(VecDeque::from([Some(baseline), Some(changed)])));
        let probe_values = probes.clone();
        let task = spawn(run_host_route_monitor(
            Arc::downgrade(&shared),
            Duration::from_secs(1),
            move || probe_values.lock().unwrap().pop_front().unwrap(),
        ));
        yield_now().await; // baseline
        advance(Duration::from_secs(1)).await;
        yield_now().await; // next hop changed only
        assert_eq!(shared.host_network_generation(), 1);
        drop(shared);
        task.abort();
    }

    #[test]
    fn next_hop_fallback_preserves_last_known_value() {
        let mut cache = NextHopCache::default();
        let gateway = ipv4("192.0.2.1");

        assert_eq!(
            record_next_hop(&mut cache.ipv4, NextHopProbe::Unavailable),
            None
        );
        assert_eq!(
            record_next_hop(&mut cache.ipv4, NextHopProbe::Known(Some(gateway))),
            Some(gateway)
        );
        assert_eq!(
            record_next_hop(&mut cache.ipv4, NextHopProbe::Unavailable),
            Some(gateway)
        );
        assert_eq!(
            record_next_hop(&mut cache.ipv4, NextHopProbe::Known(None)),
            None
        );
        assert_eq!(
            record_next_hop(&mut cache.ipv4, NextHopProbe::Unavailable),
            None
        );
        assert_eq!(cache.ipv6, None);
    }

    #[cfg(target_os = "linux")]
    fn interface_names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_string()).collect()
    }

    #[cfg(target_os = "linux")]
    fn ipv4_hex(octets: [u8; 4]) -> String {
        format!("{:08X}", u32::from_ne_bytes(octets))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ipv4_default_gateway_decodes_native_endian_hex() {
        let gateway = ipv4_hex([192, 168, 1, 1]);
        let routes = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             eth0\t00000000\t{gateway}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        );

        assert_eq!(
            parse_ipv4_default_gateway(&routes, &[]),
            Some(ipv4("192.168.1.1"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ipv4_default_gateway_selects_lowest_metric_gateway_route() {
        let g200 = ipv4_hex([10, 0, 0, 9]);
        let g50 = ipv4_hex([10, 0, 0, 2]);
        let g10 = ipv4_hex([10, 0, 0, 3]);
        let g5 = ipv4_hex([10, 0, 0, 4]);
        let other = ipv4_hex([10, 0, 0, 5]);
        let routes = format!(
            "\
Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0 00000000 {g200} 0003 0 0 200 00000000 0 0 0
eth0 00000000 {g50} 0003 0 0 50 00000000 0 0 0
eth0 00000000 {g10} 0001 0 0 10 00000000 0 0 0
eth0 00000000 {g5} 0002 0 0 5 00000000 0 0 0
eth1 0100000A {other} 0003 0 0 0 00000000 0 0 0
malformed row
"
        );

        assert_eq!(
            parse_ipv4_default_gateway(&routes, &[]),
            Some(ipv4("10.0.0.2"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ipv4_default_gateway_equal_metric_preserves_kernel_order() {
        let first = ipv4_hex([10, 0, 0, 9]);
        let second = ipv4_hex([10, 0, 0, 2]);
        let third = ipv4_hex([10, 0, 0, 5]);
        let routes = format!(
            "\
Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0 00000000 {first} 0003 0 0 50 00000000 0 0 0
eth0 00000000 {second} 0003 0 0 50 00000000 0 0 0
eth0 00000000 {third} 0003 0 0 50 00000000 0 0 0
"
        );

        assert_eq!(
            parse_ipv4_default_gateway(&routes, &[]),
            Some(ipv4("10.0.0.9"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ipv4_default_gateway_filters_selected_interfaces() {
        let eth0 = ipv4_hex([10, 0, 0, 9]);
        let eth1 = ipv4_hex([10, 0, 0, 2]);
        let routes = format!(
            "\
Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0 00000000 {eth0} 0003 0 0 50 00000000 0 0 0
eth1 00000000 {eth1} 0003 0 0 10 00000000 0 0 0
"
        );

        assert_eq!(
            parse_ipv4_default_gateway(&routes, &interface_names(&["eth0"])),
            Some(ipv4("10.0.0.9"))
        );
        assert_eq!(
            parse_ipv4_default_gateway(&routes, &interface_names(&["eth1"])),
            Some(ipv4("10.0.0.2"))
        );
        assert_eq!(
            parse_ipv4_default_gateway(&routes, &interface_names(&["wlan0"])),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ipv4_default_gateway_rejects_unspecified_gateway() {
        let valid = ipv4_hex([10, 0, 0, 2]);
        let routes = format!(
            "\
Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0 00000000 00000000 0003 0 0 0 00000000 0 0 0
eth0 00000000 {valid} 0003 0 0 50 00000000 0 0 0
"
        );

        assert_eq!(
            parse_ipv4_default_gateway(&routes, &[]),
            Some(ipv4("10.0.0.2"))
        );
        assert_eq!(
            parse_ipv4_default_gateway("eth0 00000000 00000000 0003 0 0 10 00000000 0 0 0\n", &[],),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ipv4_default_gateway_requires_zero_mask_and_full_row() {
        let nonzero_mask = ipv4_hex([10, 0, 0, 9]);
        let valid = ipv4_hex([10, 0, 0, 2]);
        let routes = format!(
            "\
Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0 00000000 {nonzero_mask} 0003 0 0 10 00FFFFFF 0 0 0
eth0 00000000 {nonzero_mask} 0003 0 0 5
eth0 00000000 {valid} 0003 0 0 50 00000000 0 0 0
"
        );

        assert_eq!(
            parse_ipv4_default_gateway(&routes, &[]),
            Some(ipv4("10.0.0.2"))
        );
        assert_eq!(
            parse_ipv4_default_gateway(
                &format!("eth0 00000000 {nonzero_mask} 0003 0 0 10 00FFFFFF 0 0 0\n"),
                &[],
            ),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ipv6_default_gateway_selects_lowest_metric_gateway_route() {
        let routes = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000010 00000000 00000000 00000003 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000002 00000005 00000000 00000000 00000003 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000003 00000001 00000000 00000000 00000002 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000004 00000001 00000000 00000000 00000001 eth0
fd426d73006200010000000000000000 40 00000000000000000000000000000000 00 20010db8000000000000000000000005 00000000 00000000 00000000 00000003 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000006 00000000 00000000 00000000 80200001 lo
";

        assert_eq!(
            parse_ipv6_default_gateway(routes, &[]),
            Some(ipv6("2001:db8::2"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_ipv6_default_gateway_filters_interfaces_and_rejects_unspecified() {
        let routes = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000010 00000000 00000000 00000003 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000002 00000005 00000000 00000000 00000003 eth1
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000000 00000000 00000003 eth0
";

        assert_eq!(
            parse_ipv6_default_gateway(routes, &interface_names(&["eth0"])),
            Some(ipv6("2001:db8::1"))
        );
        assert_eq!(
            parse_ipv6_default_gateway(routes, &interface_names(&["eth1"])),
            Some(ipv6("2001:db8::2"))
        );
        assert_eq!(
            parse_ipv6_default_gateway(routes, &interface_names(&["wlan0"])),
            None
        );
        assert_eq!(
            parse_ipv6_default_gateway(
                "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000000 00000000 00000003 eth0\n",
                &[],
            ),
            None
        );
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
        let task = spawn(run_host_route_monitor(
            Arc::downgrade(&shared),
            Duration::from_secs(1),
            move || probe_values.lock().unwrap().pop_front().unwrap(),
        ));
        yield_now().await; // baseline
        advance(Duration::from_secs(1)).await;
        yield_now().await; // failed probe skipped
        assert_eq!(shared.host_network_generation(), 0);
        advance(Duration::from_secs(1)).await;
        yield_now().await; // same fingerprint preserved
        assert_eq!(shared.host_network_generation(), 0);
        advance(Duration::from_secs(1)).await;
        yield_now().await; // changed fingerprint
        assert_eq!(shared.host_network_generation(), 1);
        drop(shared);
        task.abort();
    }
}
