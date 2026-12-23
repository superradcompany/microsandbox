//! Upstream DNS resolution and host nameserver discovery.

#[cfg(not(windows))]
use std::ffi::CString;
#[cfg(any(target_os = "ios", target_os = "android"))]
use std::net::Ipv4Addr;
use std::net::SocketAddr;
#[cfg(not(windows))]
use std::net::{IpAddr, Ipv6Addr, SocketAddrV6};
#[cfg(all(not(windows), any(test, not(target_os = "linux"))))]
use std::path::Path;

#[cfg(not(windows))]
use resolv_conf::{Config as ResolvConfig, ScopedIp};

use crate::dns::Nameserver;

#[cfg(target_os = "macos")]
mod scdynamicstore;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// DNS port.
#[cfg(not(windows))]
const DNS_PORT: u16 = 53;

/// Path to the host resolver configuration. Used as a fallback when explicit
/// nameservers are not configured and the macOS dynamic store is unavailable.
#[cfg(not(windows))]
pub(super) const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

/// Fallback public DNS resolvers used on mobile targets when `/etc/resolv.conf` is absent.
#[cfg(any(target_os = "ios", target_os = "android"))]
const MOBILE_FALLBACK_DNS_SERVERS: [Ipv4Addr; 2] =
    [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host DNS addresses and whether they come from the resolver file.
#[cfg(not(any(windows, target_os = "linux")))]
pub(super) struct HostDnsConfig {
    pub(super) addresses: Vec<SocketAddr>,
    #[cfg(target_os = "macos")]
    pub(super) file_backed: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Nameserver {
    /// Resolve to a concrete address through the host's resolver.
    pub async fn resolve(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Addr(address) => Ok(*address),
            Self::Host { host, port } => tokio::net::lookup_host((host.as_str(), *port))
                .await?
                .next()
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("no addresses resolved for {host}:{port}"),
                    )
                }),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve configured nameservers to concrete addresses.
pub(crate) async fn resolve_nameservers(
    nameservers: &[Nameserver],
) -> std::io::Result<Vec<SocketAddr>> {
    let mut addresses = Vec::with_capacity(nameservers.len());
    let mut last_error = None;
    for nameserver in nameservers {
        match nameserver.resolve().await {
            Ok(address) => addresses.push(address),
            Err(error) => {
                tracing::warn!(nameserver = %nameserver, error = %error, "failed to resolve nameserver");
                last_error = Some(error);
            }
        }
    }
    if addresses.is_empty()
        && let Some(error) = last_error
    {
        return Err(error);
    }
    Ok(addresses)
}

/// Read the host's configured DNS servers.
#[cfg(not(any(windows, target_os = "linux")))]
pub(super) async fn read_host_dns_config() -> std::io::Result<HostDnsConfig> {
    #[cfg(target_os = "macos")]
    if let Some(addresses) = try_read_scdynamicstore() {
        return Ok(HostDnsConfig {
            addresses,
            file_backed: false,
        });
    }

    let addresses = match read_resolv_conf(Path::new(RESOLV_CONF_PATH)).await {
        Ok(servers) if !servers.is_empty() => servers,
        #[cfg(any(target_os = "ios", target_os = "android"))]
        Ok(_) | Err(_) => MOBILE_FALLBACK_DNS_SERVERS
            .into_iter()
            .map(|ip| SocketAddr::new(IpAddr::V4(ip), DNS_PORT))
            .collect(),
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        other => other?,
    };
    Ok(HostDnsConfig {
        addresses,
        #[cfg(target_os = "macos")]
        file_backed: true,
    })
}

/// Split an optional RFC 4007 zone identifier off a textual address.
///
/// `fe80::1%en0` becomes `("fe80::1", Some("en0"))`. `IpAddr`'s parser rejects the
/// `%zone` suffix outright, so it has to come off before parsing.
#[cfg(not(windows))]
fn split_zone(address: &str) -> (&str, Option<&str>) {
    match address.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (address, None),
    }
}

/// Resolve a zone identifier to an interface index.
///
/// Accepts a numeric index (including the default zone, 0) or an interface name.
/// Returns `None` for an unknown interface name.
#[cfg(not(windows))]
fn zone_to_scope_id(zone: &str) -> Option<u32> {
    if let Ok(index) = zone.parse::<u32>() {
        return Some(index);
    }

    let name = CString::new(zone).ok()?;
    // SAFETY: `name` is a valid NUL-terminated C string that outlives the call, and
    // `if_nametoindex` only reads from it. It returns 0 for an unknown interface.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// Build a nameserver address, keeping the interface scope for IPv6.
///
/// Returns `None` when the address cannot be reached as configured, so the caller
/// drops that entry and falls back rather than forwarding to scope 0.
#[cfg(not(windows))]
fn nameserver_addr(address: IpAddr, zone: Option<&str>) -> Option<SocketAddr> {
    let address = match address {
        IpAddr::V4(address) => return Some(SocketAddr::from((address, DNS_PORT))),
        IpAddr::V6(address) => address,
    };

    let scope_id = nameserver_scope_id(address, zone)?;
    Some(SocketAddr::V6(SocketAddrV6::new(
        address, DNS_PORT, 0, scope_id,
    )))
}

#[cfg(not(windows))]
fn nameserver_scope_id(address: Ipv6Addr, zone: Option<&str>) -> Option<u32> {
    // Keep resolvers that are reachable with the default scope when an interface is absent.
    let scope_id = zone.and_then(zone_to_scope_id).unwrap_or(0);
    if scope_id == 0 && address.is_unicast_link_local() {
        tracing::warn!(
            %address,
            ?zone,
            "skipping link-local IPv6 nameserver without a usable interface zone"
        );
        return None;
    }

    Some(scope_id)
}

#[cfg(target_os = "macos")]
fn try_read_scdynamicstore() -> Option<Vec<SocketAddr>> {
    match scdynamicstore::read_dns_servers() {
        Ok(servers) if !servers.is_empty() => Some(servers),
        Ok(_) => {
            tracing::debug!(
                "SCDynamicStore returned no nameservers; falling back to /etc/resolv.conf"
            );
            None
        }
        Err(error) => {
            tracing::debug!(%error, "SCDynamicStore lookup failed; falling back to /etc/resolv.conf");
            None
        }
    }
}

#[cfg(all(not(windows), any(test, not(target_os = "linux"))))]
async fn read_resolv_conf(path: &Path) -> std::io::Result<Vec<SocketAddr>> {
    let bytes = tokio::fs::read(path).await?;
    parse_resolv_conf(&bytes)
}

#[cfg(not(windows))]
pub(super) fn parse_resolv_conf(bytes: &[u8]) -> std::io::Result<Vec<SocketAddr>> {
    let config = ResolvConfig::parse(resolv_conf_with_numeric_zones(bytes))
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))?;
    Ok(config
        .nameservers
        .into_iter()
        .filter_map(|nameserver| match nameserver {
            ScopedIp::V4(address) => nameserver_addr(IpAddr::V4(address), None),
            ScopedIp::V6(address, zone) => nameserver_addr(IpAddr::V6(address), zone.as_deref()),
        })
        .collect())
}

/// Translate interface names such as `eth0.20` before resolv-conf parses them.
/// It accepts only alphanumeric zones. Pass other directives through verbatim.
#[cfg(not(windows))]
fn resolv_conf_with_numeric_zones(bytes: &[u8]) -> Vec<u8> {
    let mut normalized = Vec::with_capacity(bytes.len());

    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        let Some((address, zone)) = resolv_conf_punctuated_zone(line) else {
            normalized.extend_from_slice(line);
            continue;
        };

        if let Some(scope_id) = nameserver_scope_id(address, Some(zone)) {
            normalized.extend_from_slice(format!("nameserver {address}%{scope_id}").as_bytes());
        }
        normalized.push(b'\n');
    }

    normalized
}

#[cfg(not(windows))]
fn resolv_conf_punctuated_zone(line: &[u8]) -> Option<(Ipv6Addr, &str)> {
    let text = std::str::from_utf8(line).ok()?;
    let mut words = text.split([';', '#']).next()?.split_whitespace();
    if words.next()? != "nameserver" {
        return None;
    }

    let (address, zone) = split_zone(words.next()?);
    let zone = zone?;
    if words.next().is_some()
        || !zone.contains(['.', '-', '_'])
        || !zone
            .chars()
            .all(|character| character.is_alphanumeric() || matches!(character, '.' | '-' | '_'))
    {
        return None;
    }

    Some((address.parse().ok()?, zone))
}

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

#[cfg(target_os = "macos")]
pub(super) use scdynamicstore::HostDnsWatch;

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_resolv_conf_parses_nameservers() {
        let path = std::env::temp_dir().join(format!("msb-resolv-{}.conf", std::process::id()));
        std::fs::write(
            &path,
            "# comment line\n\
             nameserver 1.1.1.1\n\
             nameserver 8.8.8.8  # inline comment\n\
             search example.com\n\
             options ndots:5\n\
             nameserver 2606:4700:4700::1111\n\
             \n",
        )
        .unwrap();

        let servers = read_resolv_conf(&path).await.expect("read ok");
        std::fs::remove_file(&path).ok();

        assert_eq!(servers.len(), 3);
        assert_eq!(servers[0], "1.1.1.1:53".parse().unwrap());
        assert_eq!(servers[1], "8.8.8.8:53".parse().unwrap());
        assert_eq!(servers[2], "[2606:4700:4700::1111]:53".parse().unwrap());
    }

    #[tokio::test]
    async fn read_resolv_conf_missing_file_errs() {
        assert!(
            read_resolv_conf(Path::new("/nonexistent/path/to/resolv.conf"))
                .await
                .is_err()
        );
    }

    #[test]
    fn split_zone_separates_an_interface_suffix() {
        assert_eq!(split_zone("fe80::1%en0"), ("fe80::1", Some("en0")));
    }

    #[test]
    fn split_zone_leaves_a_plain_address_alone() {
        assert_eq!(
            split_zone("2606:4700:4700::1111"),
            ("2606:4700:4700::1111", None)
        );
        assert_eq!(split_zone("1.1.1.1"), ("1.1.1.1", None));
    }

    #[test]
    fn link_local_keeps_a_numeric_zone_as_its_scope() {
        let address = nameserver_addr("fe80::1".parse().unwrap(), Some("1")).expect("kept");
        match address {
            SocketAddr::V6(address) => {
                assert_eq!(address.scope_id(), 1);
                assert_eq!(address.port(), DNS_PORT);
            }
            other => panic!("expected V6, got {other}"),
        }
    }

    // The bug: a scoped link-local nameserver was dropped entirely, leaving no
    // usable upstream at all on an IPv6-only network.
    #[test]
    fn link_local_with_a_zone_is_not_discarded() {
        assert!(nameserver_addr("fe80::1".parse().unwrap(), Some("1")).is_some());
    }

    #[test]
    fn link_local_requires_a_nonzero_scope() {
        assert!(nameserver_addr("fe80::1".parse().unwrap(), None).is_none());
        assert!(nameserver_addr("fe80::1".parse().unwrap(), Some("0")).is_none());
    }

    #[test]
    fn link_local_with_an_unknown_interface_is_dropped() {
        let zone = "msb-no-such-interface";
        assert!(nameserver_addr("fe80::1".parse().unwrap(), Some(zone)).is_none());
    }

    #[test]
    fn a_routable_ipv6_address_needs_no_zone() {
        let address = nameserver_addr("2606:4700:4700::1111".parse().unwrap(), None).expect("kept");
        assert_eq!(address, "[2606:4700:4700::1111]:53".parse().unwrap());
    }

    #[test]
    fn ipv4_is_unaffected_by_zone_handling() {
        let address = nameserver_addr("1.1.1.1".parse().unwrap(), None).expect("kept");
        assert_eq!(address, "1.1.1.1:53".parse().unwrap());
    }

    #[tokio::test]
    async fn read_resolv_conf_keeps_a_scoped_link_local_nameserver() {
        let path =
            std::env::temp_dir().join(format!("msb-resolv-zone-{}.conf", std::process::id()));
        // Interface 1 is loopback on both macOS and Linux, so the zone resolves
        // without assuming a particular NIC name.
        std::fs::write(&path, "nameserver fe80::1%1\nnameserver 1.1.1.1\n").unwrap();

        let servers = read_resolv_conf(&path).await.expect("read ok");
        std::fs::remove_file(&path).ok();

        assert_eq!(
            servers.len(),
            2,
            "scoped link-local entry was dropped: {servers:?}"
        );
        match servers[0] {
            SocketAddr::V6(address) => assert_eq!(address.scope_id(), 1),
            other => panic!("expected V6, got {other}"),
        }
        assert_eq!(servers[1], "1.1.1.1:53".parse().unwrap());
    }

    #[test]
    fn resolv_conf_keeps_a_loopback_nameserver_when_it_can_use_default_scope() {
        for input in ["nameserver ::1%0\n", "nameserver ::1%msbnoiface\n"] {
            let servers = parse_resolv_conf(input.as_bytes()).unwrap();

            assert_eq!(servers, ["[::1]:53".parse::<SocketAddr>().unwrap()]);
        }
    }

    #[test]
    fn resolv_conf_keeps_other_nameservers_when_a_dotted_interface_is_missing() {
        let servers = parse_resolv_conf(
            b"nameserver 9.9.9.9\n\
              nameserver fe80::1%msb.no-such # stale interface\n\
              nameserver 1.1.1.1\n",
        )
        .unwrap();

        assert_eq!(
            servers,
            [
                "9.9.9.9:53".parse::<SocketAddr>().unwrap(),
                "1.1.1.1:53".parse().unwrap(),
            ]
        );
    }
}
