//! Shared sandbox configuration checks.

#[cfg(feature = "local")]
use std::net::{IpAddr, SocketAddr};

#[cfg(feature = "local")]
use microsandbox_image::Reference;
#[cfg(feature = "local")]
use microsandbox_protocol::bootstrap::{
    validate_nonempty_bootstrap_string, validate_unique_rlimit_resource,
};
#[cfg(all(feature = "local", feature = "net"))]
use microsandbox_types::{OutboundProxy, SecretSource};
#[cfg(feature = "local")]
use microsandbox_types::{PortProtocol, PublishedPortSpec};
#[cfg(feature = "local")]
use socket2::{Domain, Protocol, Socket, Type};

#[cfg(feature = "local")]
use super::{
    SandboxConfig, SandboxConfigPatch,
    builder::SandboxBuilder,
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
        SandboxBuilder::validate_contents(&mut config)?;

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
        validate_published_ports(&config)?;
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

#[cfg(all(feature = "local", feature = "net"))]
pub(super) fn validate_published_ports(config: &SandboxConfig) -> MicrosandboxResult<()> {
    let ports = &config.spec.network.ports;
    if !config.spec.network.enabled || ports.len() < 2 {
        return Ok(());
    }

    // The host assigns an ephemeral port for every mapping with host port zero.
    let mut fixed_ports: Vec<_> = ports.iter().filter(|port| port.host_port != 0).collect();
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
    if a.is_ipv4() == b.is_ipv4() {
        return a == b || a.ip().is_unspecified() || b.ip().is_unspecified();
    }
    let ipv6 = if a.is_ipv6() { a } else { b };
    if !ipv6.ip().is_unspecified() {
        return false;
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
