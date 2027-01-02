//! Shared sandbox configuration checks.

#[cfg(feature = "local")]
use std::net::{IpAddr, SocketAddr};

#[cfg(feature = "local")]
use microsandbox_image::Reference;
#[cfg(all(feature = "local", feature = "net"))]
use microsandbox_network::config::{IpFamilies, PortProtocol as NetworkPortProtocol};
#[cfg(feature = "local")]
use microsandbox_protocol::bootstrap::{
    validate_nonempty_bootstrap_string, validate_unique_rlimit_resource,
};
#[cfg(all(feature = "local", feature = "net"))]
use microsandbox_types::{DeploymentProfile, NetworkSpec, OutboundProxy, SecretSource};
#[cfg(feature = "local")]
use microsandbox_types::{PortProtocol, PublishedPortSpec};
#[cfg(feature = "local")]
use socket2::{Domain, Protocol, Socket, Type};

#[cfg(feature = "local")]
use super::{
    SandboxConfig, SandboxConfigPatch,
    builder::{SandboxBuilder, StartingResources},
    types::{RootfsSource, VolumeMount},
};
#[cfg(feature = "local")]
use crate::config::{GlobalConfig, GlobalConfigPatch};
#[cfg(all(feature = "local", feature = "net"))]
use crate::secret_store::backend::SecretStore;
#[cfg(feature = "local")]
use crate::snapshot::SnapshotReference;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
impl SandboxConfig {
    /// Check explicit configuration against built-in local defaults without a backend.
    ///
    /// Published UDP checks use the current host routes to infer guest address families.
    /// Does not load managed settings, image or snapshot metadata, test bind availability,
    /// resolve secret values, or check runtime capabilities. Snapshot `Auto` references
    /// denote local group names; paths must already be classified and anchored by the caller.
    /// A snapshot leaves image-dependent checks deferred until creation. This does not
    /// guarantee launch success.
    #[doc(hidden)]
    pub fn validate_offline(
        options: SandboxConfigPatch,
        snapshot: Option<SnapshotReference>,
    ) -> MicrosandboxResult<()> {
        let defaults = SandboxConfigPatch::from_defaults(&GlobalConfigPatch::from_present_fields(
            GlobalConfig::default(),
        ));
        let explicit_cpus = options.spec.resources.cpus;
        let explicit_memory_mib = options.spec.resources.memory_mib;
        let mut config = Self::default();
        config.apply_layers(None, options, Some(defaults))?;
        match &snapshot {
            Some(SnapshotReference::Auto(group)) => {
                crate::context::local::snapshot::validate_group_name(group)?;
            }
            Some(SnapshotReference::Id(id)) => {
                crate::snapshot::SnapshotId::new(id)?;
            }
            Some(SnapshotReference::Path(_)) | None => {}
        }
        config.snapshot_reference = snapshot;
        if config.snapshot_reference.is_none()
            && let RootfsSource::Oci(oci) = &config.spec.image
        {
            parse_image_reference(&oci.reference)?;
        }
        // An omitted allocation can come from the snapshot. A built-in default is
        // only a suitable comparison when there is no snapshot source.
        let starting = if config.snapshot_reference.is_some() {
            StartingResources {
                cpus: explicit_cpus,
                memory_mib: explicit_memory_mib,
            }
        } else {
            StartingResources {
                cpus: Some(config.spec.resources.cpus),
                memory_mib: Some(config.spec.resources.memory_mib),
            }
        };
        SandboxBuilder::validate_contents(&mut config, starting)?;

        #[cfg(feature = "net")]
        validate_offline_secret_store_refs(&config)?;

        let mut seen_rlimits = Vec::new();
        for rlimit in &config.spec.rlimits {
            let resource = rlimit.resource.as_str();
            validate_unique_rlimit_resource(resource, &seen_rlimits)
                .map_err(MicrosandboxError::InvalidConfig)?;
            seen_rlimits.push(resource.to_string());
        }
        if let Some(user) = &config.spec.runtime.user {
            validate_nonempty_bootstrap_string("bootstrap user", user)
                .map_err(MicrosandboxError::InvalidConfig)?;
        }
        if let RootfsSource::DiskImage {
            fstype: Some(fstype),
            ..
        } = &config.spec.image
        {
            validate_nonempty_bootstrap_string("disk root fstype", fstype)
                .map_err(MicrosandboxError::InvalidConfig)?;
        }
        let mut disk_paths = Vec::new();
        for mount in &config.spec.mounts {
            if let VolumeMount::DiskImage { host, fstype, .. } = mount {
                if let Some(fstype) = fstype {
                    validate_nonempty_bootstrap_string("disk mount fstype", fstype)
                        .map_err(MicrosandboxError::InvalidConfig)?;
                }
                reject_duplicate_disk_path(&mut disk_paths, host)?;
            }
        }
        #[cfg(feature = "net")]
        validate_published_ports(&config.spec.network, config.spec.deployment_profile)?;
        if config.snapshot_reference.is_some() {
            super::patch::validate_snapshot_patch_paths(&config.spec.patches)?;
        } else {
            super::patch::validate_patch_paths(&config.spec.image, &config.spec.patches)?;
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
pub(crate) fn parse_image_reference(reference: &str) -> MicrosandboxResult<Reference> {
    reference.parse().map_err(|error| {
        MicrosandboxError::InvalidConfig(format!("invalid image reference: {error}"))
    })
}

/// Reject malformed or reserved caller-supplied host secret-store references offline.
#[cfg(all(feature = "local", feature = "net"))]
fn validate_offline_secret_store_refs(config: &SandboxConfig) -> MicrosandboxResult<()> {
    if let Some(secrets) = &config.spec.network.secrets {
        for entry in &secrets.secrets {
            if let Some(SecretSource::Store { reference }) = &entry.source {
                SecretStore::verify_user_reference(reference)?;
            }
        }
    }

    if let Some(proxy) = &config.spec.network.outbound_proxy {
        let password = match proxy {
            OutboundProxy::HttpConnect {
                credentials: Some(credentials),
                ..
            } => Some(&credentials.password),
            OutboundProxy::Socks5 {
                credentials: Some(credentials),
                ..
            } => Some(&credentials.password),
            _ => None,
        };
        if let Some(SecretSource::Store { reference }) = password {
            SecretStore::verify_user_reference(reference)?;
        }
    }

    Ok(())
}

/// Compare supplied paths; callers choose literal or canonical host identity.
pub(super) fn reject_duplicate_disk_path(
    seen: &mut Vec<std::path::PathBuf>,
    path: &std::path::Path,
) -> MicrosandboxResult<()> {
    if seen.iter().any(|previous| previous == path) {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "disk-image volumes cannot share the same host path: {}",
            path.display()
        )));
    }
    seen.push(path.to_path_buf());
    Ok(())
}

/// Reject overlapping listeners in an effective local network configuration.
#[cfg(all(feature = "local", feature = "net"))]
pub(crate) fn validate_published_ports(
    network: &NetworkSpec,
    profile: DeploymentProfile,
) -> MicrosandboxResult<()> {
    let ports = &network.ports;
    // The runtime clears published ports in multi-tenant mode.
    if !network.enabled || profile == DeploymentProfile::MultiTenant || ports.len() < 2 {
        return Ok(());
    }

    // The host assigns an ephemeral port for every mapping with host port zero.
    let mut fixed_ports: Vec<_> = published_listener_ports(network, ports)
        .filter(|port| port.host_port != 0)
        .collect();
    // Only compare mappings for the same port, even when given large expanded ranges.
    fixed_ports.sort_by_key(|port| port.host_port);
    for group in fixed_ports.chunk_by(|a, b| a.host_port == b.host_port) {
        for (index, port) in group.iter().enumerate() {
            if let Some(other) = group[..index]
                .iter()
                .find(|other| ports_overlap(port, other))
            {
                let message = port_overlap_message(port, other);
                return Err(MicrosandboxError::InvalidConfig(message));
            }
        }
    }

    Ok(())
}

/// The runtime skips UDP mappings with no matching guest address family.
#[cfg(all(feature = "local", feature = "net"))]
pub(super) fn published_listener_ports<'a>(
    network: &NetworkSpec,
    ports: &'a [PublishedPortSpec],
) -> impl Iterator<Item = &'a PublishedPortSpec> + use<'a> {
    let guest_families = ports
        .iter()
        .any(|port| port.protocol == PortProtocol::Udp)
        .then(|| {
            let explicit =
                network
                    .interface
                    .as_ref()
                    .map_or_else(IpFamilies::default, |interface| IpFamilies {
                        ipv4: interface.ipv4_address.is_some(),
                        ipv6: interface.ipv6_address.is_some(),
                    });
            let endpoints = ports.iter().filter_map(|port| {
                let bind = port.host_bind.parse().ok()?;
                let protocol = match port.protocol {
                    PortProtocol::Tcp => NetworkPortProtocol::Tcp,
                    PortProtocol::Udp => NetworkPortProtocol::Udp,
                };
                Some((bind, protocol))
            });
            IpFamilies::host_routes().for_guest(explicit, endpoints)
        });

    ports
        .iter()
        .filter(move |port| match (port.protocol, guest_families) {
            (PortProtocol::Udp, Some(families)) => match port.host_bind.parse() {
                Ok(bind) => families.supports_udp_bind(bind),
                Err(_) => true,
            },
            _ => true,
        })
}

#[cfg(feature = "local")]
pub(super) fn port_endpoint(bind: &str, port: u16) -> Option<SocketAddr> {
    bind.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port))
}

#[cfg(feature = "local")]
pub(super) fn ports_overlap(a: &PublishedPortSpec, b: &PublishedPortSpec) -> bool {
    if a.host_port != b.host_port || a.protocol != b.protocol {
        return false;
    }
    let protocol = a.protocol;
    let (Some(a), Some(b)) = (
        port_endpoint(&a.host_bind, a.host_port),
        port_endpoint(&b.host_bind, b.host_port),
    ) else {
        return false;
    };
    if a == b {
        return true;
    }

    let addresses_overlap = match (a.ip().to_canonical(), b.ip().to_canonical()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a == b || a.is_unspecified() || b.is_unspecified(),
        (IpAddr::V6(a), IpAddr::V6(b)) => return a.is_unspecified() || b.is_unspecified(),
        (IpAddr::V6(v6), _) | (_, IpAddr::V6(v6)) => v6.is_unspecified(),
    };
    if !addresses_overlap || (a.is_ipv4() && b.is_ipv4()) {
        return addresses_overlap;
    }

    // The publisher leaves IPV6_V6ONLY at the host default. An unbound socket
    // reads that same default without changing sysctls or reserving a port.
    // If IPv6 is unavailable, preflight will report the actual bind error.
    let (kind, protocol) = match protocol {
        PortProtocol::Tcp => (Type::STREAM, Protocol::TCP),
        PortProtocol::Udp => (Type::DGRAM, Protocol::UDP),
    };
    Socket::new(Domain::IPV6, kind, Some(protocol))
        .and_then(|socket| socket.only_v6())
        .is_ok_and(|only_v6| !only_v6)
}

#[cfg(feature = "local")]
pub(super) fn port_overlap_message(port: &PublishedPortSpec, other: &PublishedPortSpec) -> String {
    let port = format_port(port);
    let other = format_port(other);
    format!("published port {port} overlaps {other}")
}

#[cfg(feature = "local")]
pub(super) fn format_port(port: &PublishedPortSpec) -> String {
    let address = port_endpoint(&port.host_bind, port.host_port)
        .map(|address| address.to_string())
        .unwrap_or_else(|| port.host_bind.clone());
    let protocol = match port.protocol {
        PortProtocol::Tcp => "tcp",
        PortProtocol::Udp => "udp",
    };
    format!("{address}:{}/{protocol}", port.guest_port)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, feature = "local", feature = "net"))]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use microsandbox_types::InterfaceOverrides;

    use super::*;

    #[test]
    fn mapped_udp_overlaps_when_both_guest_families_are_configured() {
        let accepts_ipv4 = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
            .and_then(|socket| socket.only_v6())
            .is_ok_and(|only_v6| !only_v6);
        let network = NetworkSpec {
            enabled: true,
            interface: Some(InterfaceOverrides {
                ipv4_address: Some(Ipv4Addr::new(172, 16, 0, 2)),
                ipv6_address: Some(Ipv6Addr::new(0xfd42, 0x6d73, 0x62, 0, 0, 0, 0, 2)),
                ..Default::default()
            }),
            ports: ["127.0.0.1", "::ffff:127.0.0.1"]
                .map(|bind| PublishedPortSpec {
                    host_bind: bind.into(),
                    host_port: 8000,
                    guest_port: 53,
                    protocol: PortProtocol::Udp,
                })
                .into(),
            ..Default::default()
        };

        let result = validate_published_ports(&network, DeploymentProfile::SingleTenant);

        if accepts_ipv4 {
            assert!(result.unwrap_err().to_string().contains("overlaps"));
        } else {
            result.unwrap();
        }
    }

    #[test]
    fn mapped_ipv6_published_ports_follow_socket_default() {
        for (protocol, other_protocol, kind, socket_protocol) in [
            (
                PortProtocol::Tcp,
                PortProtocol::Udp,
                Type::STREAM,
                Protocol::TCP,
            ),
            (
                PortProtocol::Udp,
                PortProtocol::Tcp,
                Type::DGRAM,
                Protocol::UDP,
            ),
        ] {
            let accepts_ipv4 = Socket::new(Domain::IPV6, kind, Some(socket_protocol))
                .and_then(|socket| socket.only_v6())
                .is_ok_and(|only_v6| !only_v6);
            let port = |bind: &str, guest_port, protocol| PublishedPortSpec {
                host_bind: bind.into(),
                host_port: 8000,
                guest_port,
                protocol,
            };

            for (left, right, expected) in [
                ("127.0.0.1", "::ffff:127.0.0.1", accepts_ipv4),
                ("0.0.0.0", "::ffff:127.0.0.1", accepts_ipv4),
                ("127.0.0.1", "::ffff:0.0.0.0", accepts_ipv4),
                ("::ffff:0.0.0.0", "::ffff:127.0.0.1", accepts_ipv4),
                ("::", "::ffff:127.0.0.1", accepts_ipv4),
                ("127.0.0.1", "::ffff:127.0.0.2", false),
                ("::1", "::ffff:0.0.0.0", false),
            ] {
                let a = port(left, 80, protocol);
                let b = port(right, 90, protocol);
                assert_eq!(ports_overlap(&a, &b), expected, "{left} {right}");
                assert_eq!(ports_overlap(&b, &a), expected, "{right} {left}");
                assert!(!ports_overlap(&a, &port(right, 90, other_protocol)));
            }
        }
    }

    #[test]
    fn validate_offline_validates_interface_mtu_bounds() {
        use microsandbox_types::{
            InterfaceOverridesPatch, NetworkSpecPatch, OciRootfsSource, RootfsSource,
            SandboxSpecPatch,
        };

        let make_patch = |mtu: u16| SandboxConfigPatch {
            spec: SandboxSpecPatch::new()
                .name("mtu-check".to_string())
                .image(RootfsSource::Oci(OciRootfsSource {
                    reference: "alpine:latest".to_string(),
                    root_disk: None,
                }))
                .network(
                    NetworkSpecPatch::new().interface(InterfaceOverridesPatch::new().mtu(mtu)),
                ),
            ..Default::default()
        };

        for invalid in [0, 67] {
            let err = SandboxConfig::validate_offline(make_patch(invalid), None).unwrap_err();
            assert!(
                matches!(err, MicrosandboxError::InvalidConfig(ref message) if message.contains("68") && message.contains("65535")),
                "MTU {invalid}: {err:?}"
            );
        }

        for valid in [68, 65_535] {
            SandboxConfig::validate_offline(make_patch(valid), None)
                .unwrap_or_else(|err| panic!("MTU {valid} should be valid: {err}"));
        }
    }
}
