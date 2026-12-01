//! Upstream DNS resolution and host nameserver discovery.

use std::net::SocketAddr;
#[cfg(not(windows))]
use std::net::{IpAddr, Ipv6Addr, SocketAddrV6};
#[cfg(not(windows))]
use std::path::Path;

#[cfg(not(windows))]
use resolv_conf::Config as ResolvConfig;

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
const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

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

/// Split an optional RFC 4007 zone identifier off a textual address.
///
/// `fe80::1%en0` becomes `("fe80::1", Some("en0"))`. `IpAddr`'s parser rejects the
/// `%zone` suffix outright, so it has to come off before parsing.
#[cfg(not(windows))]
pub(super) fn split_zone(address: &str) -> (&str, Option<&str>) {
    match address.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (address, None),
    }
}

/// Resolve a zone identifier to an interface index.
///
/// Accepts a numeric index or an interface name. Returns `None` for an unknown
/// name so the caller can fall back instead of sending to interface 0.
#[cfg(not(windows))]
fn zone_to_scope_id(zone: &str) -> Option<u32> {
    if let Ok(index) = zone.parse::<u32>() {
        return (index != 0).then_some(index);
    }
    let name = std::ffi::CString::new(zone).ok()?;
    // SAFETY: `name` is a valid NUL-terminated C string that outlives the call, and
    // `if_nametoindex` only reads from it. It returns 0 for an unknown interface.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// True for `fe80::/10`, which cannot be reached without an interface scope.
#[cfg(not(windows))]
fn is_link_local(address: &Ipv6Addr) -> bool {
    address.segments()[0] & 0xffc0 == 0xfe80
}

/// Build a nameserver address, keeping the interface scope for IPv6.
///
/// Returns `None` when the address cannot be reached as configured, so the caller
/// drops that entry and falls back rather than forwarding to scope 0.
#[cfg(not(windows))]
pub(super) fn nameserver_addr(address: IpAddr, zone: Option<&str>) -> Option<SocketAddr> {
    let address = match address {
        IpAddr::V4(address) => return Some(SocketAddr::from((address, DNS_PORT))),
        IpAddr::V6(address) => address,
    };

    let scope_id = match zone {
        Some(zone) => match zone_to_scope_id(zone) {
            Some(scope_id) => scope_id,
            None => {
                tracing::warn!(
                    %address,
                    zone,
                    "skipping IPv6 nameserver whose zone does not name a known interface"
                );
                return None;
            }
        },
        None => 0,
    };

    // A link-local upstream with no scope is unusable: the kernel cannot pick an
    // interface for it, so sending would fail per query. Drop it and let the
    // caller fall back to a routable resolver.
    if scope_id == 0 && is_link_local(&address) {
        tracing::warn!(
            %address,
            "skipping link-local IPv6 nameserver that carries no interface zone"
        );
        return None;
    }

    Some(SocketAddr::V6(SocketAddrV6::new(
        address, DNS_PORT, 0, scope_id,
    )))
}

/// Read the host's configured DNS servers.
#[cfg(not(windows))]
pub(crate) async fn read_host_dns_servers() -> std::io::Result<Vec<SocketAddr>> {
    #[cfg(target_os = "macos")]
    if let Some(servers) = try_read_scdynamicstore() {
        return Ok(servers);
    }
    read_resolv_conf(Path::new(RESOLV_CONF_PATH)).await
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

#[cfg(not(windows))]
async fn read_resolv_conf(path: &Path) -> std::io::Result<Vec<SocketAddr>> {
    let bytes = tokio::fs::read(path).await?;
    let config = ResolvConfig::parse(&bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))?;
    // `ScopedIp::V6` carries the zone, but `IpAddr::from` drops it, so match instead
    // of converting.
    Ok(config
        .nameservers
        .into_iter()
        .filter_map(|nameserver| match nameserver {
            resolv_conf::ScopedIp::V4(address) => nameserver_addr(IpAddr::V4(address), None),
            resolv_conf::ScopedIp::V6(address, zone) => {
                nameserver_addr(IpAddr::V6(address), zone.as_deref())
            }
        })
        .collect())
}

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

    // --- RFC 4007 zone identifiers ---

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
    fn link_local_without_a_zone_is_dropped() {
        assert!(nameserver_addr("fe80::1".parse().unwrap(), None).is_none());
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
}
