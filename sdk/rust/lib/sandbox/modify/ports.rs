//! Published-port modification planning and host-side preflight.

use std::net::{IpAddr, SocketAddr, UdpSocket};

use microsandbox_types::{PortProtocol, PublishedPortSpec};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpSocket;

use super::builder::SandboxModificationBuilder;
use super::local::ModificationPlanner;
use super::{ChangeKind, ModificationConflict, ModificationPolicy, SandboxModificationPatch};
use crate::error::Operation;
use crate::sandbox::{SandboxConfig, SandboxStatus};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SandboxConfig {
    /// Derive published ports after top-level upserts and endpoint removals.
    pub(super) fn modified_ports(
        &self,
        patch: &SandboxModificationPatch,
    ) -> Vec<PublishedPortSpec> {
        let mut result = self.spec.network.ports.clone();
        for port in &patch.ports {
            if let Some(current) = result.iter_mut().find(|entry| same_endpoint(entry, port)) {
                *current = port.clone();
            } else {
                result.push(port.clone());
            }
        }
        result.retain(|port| !removed(port, patch));
        result
    }
}

impl SandboxModificationBuilder {
    /// Check requested port changes against the host before applying them.
    pub(super) fn preflight_ports(
        &self,
        config: &SandboxConfig,
        active: Option<&SandboxConfig>,
        status: SandboxStatus,
    ) -> MicrosandboxResult<()> {
        let patch = &self.patch;
        if !needs_preflight(config, patch) {
            return Ok(());
        }
        if self.backend.as_local().is_none() {
            return Err(MicrosandboxError::local_only(Operation::SandboxModify));
        }

        let mut target = config.modified_ports(patch);
        if let Some(patch) = &patch.network {
            let mut network = config.spec.network.clone();
            network.ports = target;
            patch
                .apply_settings(&mut network)
                .map_err(|error| MicrosandboxError::InvalidConfig(error.to_string()))?;
            if !network.enabled {
                return Ok(());
            }
            target = network.ports;
        }

        // Keep successful probes alive together to detect kernel-specific overlap.
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        for port in &target {
            if !status.is_stopped()
                && active.unwrap_or(config).spec.network.enabled
                && active
                    .unwrap_or(config)
                    .spec
                    .network
                    .ports
                    .iter()
                    .any(|current| overlaps(port, current))
            {
                // The current runtime must release these sockets before they can be
                // checked. Startup is still responsible for the definitive bind.
                continue;
            }
            let address = endpoint(&port.host_bind, port.host_port).ok_or_else(|| {
                MicrosandboxError::InvalidConfig("invalid published port address".into())
            })?;
            let result = match port.protocol {
                PortProtocol::Tcp => bind_tcp(address).map(|socket| tcp.push(socket)),
                PortProtocol::Udp => UdpSocket::bind(address).map(|socket| udp.push(socket)),
            };
            result.map_err(|error| {
                MicrosandboxError::InvalidConfig(format!(
                    "cannot bind published port {}: {error}; no changes were applied",
                    format_port(port)
                ))
            })?;
        }
        Ok(())
    }
}

impl ModificationPlanner<'_> {
    pub(super) fn push_port_changes(&mut self) {
        let status = self.status;
        let config = self.config;
        let active = self.active;
        let patch = self.patch;
        let policy = self.policy;
        let network = patch.network.as_ref();
        let replace = network.is_some_and(|edit| edit.ports_replace.is_some());
        let incremental = requested(patch)
            || network.is_some_and(|edit| edit.ports_add.is_some() || edit.ports_remove.is_some());
        if (replace || incremental)
            && config.spec.deployment_profile == microsandbox_types::DeploymentProfile::MultiTenant
        {
            self.conflicts.push(ModificationConflict {
                field: "port".into(),
                message: "published ports are managed by the host for multi-tenant sandboxes"
                    .into(),
            });
            return;
        }
        if incremental
            && self.is_running()
            && policy == ModificationPolicy::NoRestart
            && self.has_deferred_ports()
        {
            self.conflicts.push(ModificationConflict { field: "port".into(), message: "saved ports differ from running ports; replace the full port list, restart, or save the edit for the next start".into() });
            return;
        }
        if !requested(patch) {
            return;
        }
        if patch.network.as_ref().is_some_and(|network| {
            network.ports_add.is_some()
                || network.ports_remove.is_some()
                || network.ports_replace.is_some()
        }) {
            self.conflicts.push(ModificationConflict {
                field: "port".into(),
                message:
                    "use either published-port edits or nested network port edits in one request"
                        .into(),
            });
            return;
        }
        let mut conflict = |message: String| {
            self.conflicts.push(ModificationConflict {
                field: "port".into(),
                message,
            })
        };
        let network_enabled = patch
            .network
            .as_ref()
            .and_then(|network| network.enabled)
            .unwrap_or(config.spec.network.enabled);
        if !cfg!(feature = "net") || (!network_enabled && !patch.ports.is_empty()) {
            conflict("published port changes require networking to be enabled".into());
        }
        for port in &patch.ports {
            if endpoint(&port.host_bind, port.host_port).is_none()
                || port.host_port == 0
                || port.guest_port == 0
            {
                conflict(
                    "published ports require an IP address and nonzero host and guest ports".into(),
                );
            }
            if removed(port, patch) {
                conflict(format!(
                    "port {} is both set and removed",
                    format_port(port)
                ));
            }
        }
        for key in &patch.ports_remove {
            if endpoint(&key.host_bind, key.host_port).is_none() || key.host_port == 0 {
                conflict("port removal requires an IP address and nonzero host port".into());
            } else if !config
                .spec
                .network
                .ports
                .iter()
                .chain(
                    active
                        .filter(|_| {
                            policy != ModificationPolicy::NextStart
                                && matches!(
                                    status,
                                    SandboxStatus::Running | SandboxStatus::Draining
                                )
                        })
                        .into_iter()
                        .flat_map(|config| &config.spec.network.ports),
                )
                .any(|port| {
                    endpoint(&port.host_bind, port.host_port)
                        == endpoint(&key.host_bind, key.host_port)
                        && port.protocol == key.protocol
                })
            {
                conflict(format!(
                    "no published port at {}:{} ({:?})",
                    key.host_bind, key.host_port, key.protocol
                ));
            }
        }
        let target = config.modified_ports(patch);
        if let Err(error) = validate(&target) {
            conflict(error.to_string());
        }

        // Restart must activate a previously saved port patch too. Next-start compares
        // only desired state so repeated saves remain no-ops.
        let active_differs = active.is_some_and(|active| {
            active.spec.network.ports.len() != target.len()
                || target.iter().any(|port| {
                    !active.spec.network.ports.iter().any(|current| {
                        same_endpoint(current, port) && current.guest_port == port.guest_port
                    })
                })
        });
        let before = if policy != ModificationPolicy::NextStart
            && matches!(status, SandboxStatus::Running | SandboxStatus::Draining)
            && active_differs
        {
            active.unwrap_or(config)
        } else {
            config
        };
        self.push_port_rows("port", &before.spec.network.ports, &target);
    }

    fn has_deferred_ports(&self) -> bool {
        self.active.is_some_and(|active| {
            let saved = &self.config.spec.network.ports;
            let running = &active.spec.network.ports;
            saved.len() != running.len()
                || saved.iter().any(|port| {
                    !running.iter().any(|other| {
                        same_endpoint(port, other) && port.guest_port == other.guest_port
                    })
                })
        })
    }

    fn port_change(
        &self,
        field: &str,
        change: ChangeKind,
        before: Option<String>,
        after: Option<String>,
        live_safe: bool,
    ) -> super::PlannedChange {
        let mut row = self.spec_change(
            field,
            change,
            before,
            after,
            "these published port changes require a restart on this runtime",
        );
        if live_safe
            && !(self.policy == ModificationPolicy::Restart && self.has_deferred_ports())
            && self.is_running()
            && self.policy != ModificationPolicy::NextStart
            && self.live.network
            && self
                .active
                .is_some_and(|active| active.spec.network.enabled)
            && let super::PlannedChange::Config(change) = &mut row
        {
            change.disposition = super::ModificationDisposition::Live;
            change.reason = Some("new connections use the updated mappings; existing TCP connections retain their destination".into());
        }
        row
    }

    /// Record readable additions, updates, and removals for published ports.
    pub(super) fn push_port_rows(
        &mut self,
        field: &str,
        before: &[PublishedPortSpec],
        target: &[PublishedPortSpec],
    ) {
        // A wildcard/interface change can overlap a socket we must first close.
        // Route these through the normal restart policy instead of failing mid-update.
        let live_safe = !target.iter().any(|port| {
            before
                .iter()
                .any(|old| overlaps(port, old) && !same_endpoint(port, old))
        });
        // A complete replacement also reconciles a live update whose reply or save
        // failed. The recorded config cannot tell us whether that update took effect.
        if before == target
            && field == "network.ports"
            && self.is_running()
            && self.policy != ModificationPolicy::NextStart
            && self.live.network
            && self
                .active
                .is_some_and(|active| active.spec.network.enabled)
        {
            self.changes.push(self.port_change(
                field,
                ChangeKind::Updated,
                None,
                Some(serde_json::to_string(target).expect("published ports serialize")),
                live_safe,
            ));
            return;
        }
        for port in target {
            let existing = before.iter().find(|other| same_endpoint(other, port));
            if existing.is_some_and(|other| other.guest_port == port.guest_port) {
                continue;
            }
            self.changes.push(self.port_change(
                field,
                if existing.is_some() {
                    ChangeKind::Updated
                } else {
                    ChangeKind::Added
                },
                existing.map(format_port),
                Some(format_port(port)),
                live_safe,
            ));
        }
        for port in before {
            if !target.iter().any(|other| same_endpoint(other, port)) {
                self.changes.push(self.port_change(
                    field,
                    ChangeKind::Removed,
                    Some(format_port(port)),
                    None,
                    live_safe,
                ));
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn requested(patch: &SandboxModificationPatch) -> bool {
    !patch.ports.is_empty() || !patch.ports_remove.is_empty()
}

/// Check mappings when they change or a saved network is enabled.
fn needs_preflight(config: &SandboxConfig, patch: &SandboxModificationPatch) -> bool {
    requested(patch)
        || patch.network.as_ref().is_some_and(|network| {
            network.ports_add.is_some()
                || network.ports_remove.is_some()
                || network.ports_replace.is_some()
                || (network.enabled == Some(true) && !config.spec.network.enabled)
        })
}

/// Reject conflicting host mappings using the publisher's socket defaults.
/// Host port zero requests an OS-assigned port and cannot collide in the plan.
pub(super) fn validate(ports: &[PublishedPortSpec]) -> MicrosandboxResult<()> {
    for (index, port) in ports.iter().enumerate() {
        if port.host_port == 0 {
            continue;
        }
        if ports[..index].iter().any(|other| overlaps(port, other)) {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "published port {} overlaps another mapping",
                format_port(port)
            )));
        }
    }
    Ok(())
}

fn endpoint(bind: &str, port: u16) -> Option<SocketAddr> {
    bind.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port))
}

fn same_endpoint(a: &PublishedPortSpec, b: &PublishedPortSpec) -> bool {
    endpoint(&a.host_bind, a.host_port) == endpoint(&b.host_bind, b.host_port)
        && a.protocol == b.protocol
        && (a.host_port != 0 || a.guest_port == b.guest_port)
}

fn removed(port: &PublishedPortSpec, patch: &SandboxModificationPatch) -> bool {
    patch.ports_remove.iter().any(|key| {
        endpoint(&key.host_bind, key.host_port) == endpoint(&port.host_bind, port.host_port)
            && key.protocol == port.protocol
    })
}

fn bind_tcp(address: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // Match the publisher's Unix reuse policy, including recently closed ports.
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(1)
}

fn overlaps(a: &PublishedPortSpec, b: &PublishedPortSpec) -> bool {
    if a.host_port == 0
        || b.host_port == 0
        || a.host_port != b.host_port
        || a.protocol != b.protocol
    {
        return false;
    }
    let protocol = a.protocol;
    let (Some(a), Some(b)) = (
        endpoint(&a.host_bind, a.host_port),
        endpoint(&b.host_bind, b.host_port),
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

fn format_port(port: &PublishedPortSpec) -> String {
    let address = endpoint(&port.host_bind, port.host_port)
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

#[cfg(all(test, feature = "net"))]
mod tests {
    use std::{net::TcpListener, sync::Arc};

    use sea_orm::{ActiveModelTrait, Set};

    use super::super::{SandboxModificationBuilder, local::LiveControl};
    use super::*;
    use crate::LocalContext;
    use crate::context::Context;
    use crate::db::entity::sandbox;
    use crate::sandbox::{ModificationDisposition, PlannedChange, PublishedPortKey};

    fn port(host: u16, guest: u16, protocol: PortProtocol) -> PublishedPortSpec {
        PublishedPortSpec {
            host_port: host,
            guest_port: guest,
            protocol,
            ..Default::default()
        }
    }

    #[test]
    fn port_plans_gate_live_changes_and_preserve_deferral() {
        let mut config = SandboxConfig::default();
        config.spec.network.enabled = true;
        config.spec.network.ports = vec![port(8080, 80, PortProtocol::Tcp)];
        for (capable, policy, expected) in [
            (
                true,
                ModificationPolicy::NoRestart,
                ModificationDisposition::Live,
            ),
            (
                true,
                ModificationPolicy::NextStart,
                ModificationDisposition::NextStart,
            ),
            (
                false,
                ModificationPolicy::NoRestart,
                ModificationDisposition::RequiresRestart,
            ),
        ] {
            for nested in [false, true] {
                let target = port(8080, 81, PortProtocol::Tcp);
                let patch = if nested {
                    SandboxModificationPatch {
                        network: Some(microsandbox_types::modify::NetworkModification {
                            ports_replace: Some(vec![target]),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }
                } else {
                    SandboxModificationPatch {
                        ports: vec![target],
                        ..Default::default()
                    }
                };
                let plan = ModificationPlanner::new(
                    "ports".into(),
                    SandboxStatus::Running,
                    &config,
                    Some(&config),
                    LiveControl {
                        network: capable,
                        ..Default::default()
                    },
                    &patch,
                    policy,
                )
                .build();
                let rows: Vec<_> = plan
                    .changes
                    .iter()
                    .filter_map(|row| match row {
                        PlannedChange::Config(row)
                            if row.field == "port" || row.field == "network.ports" =>
                        {
                            Some(row.disposition)
                        }
                        _ => None,
                    })
                    .collect();
                assert_eq!(rows, vec![expected], "nested={nested}, capable={capable}");
            }
        }
    }

    #[test]
    fn incremental_port_edits_cannot_publish_saved_ports_early() {
        let mut running = SandboxConfig::default();
        running.spec.network.enabled = true;
        let mut saved = running.clone();
        saved
            .spec
            .network
            .ports
            .push(port(8080, 80, PortProtocol::Tcp));
        for nested in [true, false] {
            let added = port(8081, 81, PortProtocol::Tcp);
            let mut patch = SandboxModificationPatch::default();
            if nested {
                patch.network = Some(microsandbox_types::modify::NetworkModification {
                    ports_add: Some(vec![added]),
                    ..Default::default()
                });
            } else {
                patch.ports.push(added);
            }
            let plan = ModificationPlanner::new(
                "ports".into(),
                SandboxStatus::Running,
                &saved,
                Some(&running),
                LiveControl {
                    network: true,
                    ..Default::default()
                },
                &patch,
                ModificationPolicy::NoRestart,
            )
            .build();
            assert!(
                plan.conflicts
                    .iter()
                    .any(|conflict| conflict.message.contains("saved ports differ"))
            );
        }
    }

    #[test]
    fn port_plans_restart_for_overlapping_binds_and_combined_settings() {
        let mut config = SandboxConfig::default();
        config.spec.network.enabled = true;
        config.spec.network.ports = vec![port(8080, 80, PortProtocol::Tcp)];
        for overlapping in [false, true] {
            let mut target = port(8080, 81, PortProtocol::Tcp);
            if overlapping {
                target.host_bind = "0.0.0.0".into();
            }
            let mut network = microsandbox_types::modify::NetworkModification {
                ports_replace: Some(vec![target]),
                ..Default::default()
            };
            if !overlapping {
                network.enabled = Some(false);
                network.ports_replace = Some(Vec::new());
            }
            let patch = SandboxModificationPatch {
                network: Some(network),
                ..Default::default()
            };
            let plan = ModificationPlanner::new(
                "ports".into(),
                SandboxStatus::Running,
                &config,
                Some(&config),
                LiveControl {
                    network: true,
                    ..Default::default()
                },
                &patch,
                ModificationPolicy::Restart,
            )
            .build();
            assert!(
                plan.changes.iter().any(|row| matches!(row,
                    PlannedChange::Config(row) if row.field == "network.ports"
                        && row.disposition == ModificationDisposition::RequiresRestart
                )),
                "{plan:?}"
            );
            assert!(plan.validate_apply_supported().is_ok());
        }
    }

    #[test]
    fn removing_one_dynamic_mapping_preserves_the_other() {
        let mut config = SandboxConfig::default();
        config.spec.network.enabled = true;
        config.spec.network.ports = vec![
            port(0, 80, PortProtocol::Tcp),
            port(0, 81, PortProtocol::Tcp),
        ];
        let patch = SandboxModificationPatch {
            network: Some(microsandbox_types::modify::NetworkModification {
                ports_replace: Some(vec![port(0, 80, PortProtocol::Tcp)]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let plan = ModificationPlanner::new(
            "ports".into(),
            SandboxStatus::Running,
            &config,
            Some(&config),
            LiveControl {
                network: true,
                ..Default::default()
            },
            &patch,
            ModificationPolicy::NoRestart,
        )
        .build();
        let rows: Vec<_> = plan
            .changes
            .iter()
            .filter_map(|row| match row {
                PlannedChange::Config(row) if row.field == "network.ports" => Some(row),
                _ => None,
            })
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].change, ChangeKind::Removed);
        assert_eq!(rows[0].before.as_deref(), Some("127.0.0.1:0:81/tcp"));
        assert_eq!(rows[0].disposition, ModificationDisposition::Live);
    }

    #[test]
    fn port_patch_preserves_other_endpoints_and_uses_restart_policies() {
        let mut config = SandboxConfig::default();
        config.spec.network.enabled = true;
        config.spec.network.ports = vec![
            port(8080, 80, PortProtocol::Tcp),
            port(8080, 53, PortProtocol::Udp),
        ];
        let patch = SandboxModificationPatch {
            ports: vec![port(8080, 3000, PortProtocol::Tcp)],
            ..Default::default()
        };
        let target = config.modified_ports(&patch);
        assert_eq!(target.len(), 2);
        assert_eq!(target[0].guest_port, 3000);
        assert_eq!(target[1].guest_port, 53);

        for (status, policy, expected) in [
            (
                SandboxStatus::Running,
                ModificationPolicy::NoRestart,
                ModificationDisposition::RequiresRestart,
            ),
            (
                SandboxStatus::Running,
                ModificationPolicy::Restart,
                ModificationDisposition::RequiresRestart,
            ),
            (
                SandboxStatus::Running,
                ModificationPolicy::NextStart,
                ModificationDisposition::NextStart,
            ),
            (
                SandboxStatus::Stopped,
                ModificationPolicy::NoRestart,
                ModificationDisposition::NextStart,
            ),
        ] {
            let plan = ModificationPlanner::new(
                "ports".into(),
                status,
                &config,
                Some(&config),
                LiveControl::default(),
                &patch,
                policy,
            )
            .build();
            assert!(plan.conflicts.is_empty());
            assert_eq!(plan.changes.len(), 1);
            let PlannedChange::Config(change) = &plan.changes[0] else {
                panic!("expected port change")
            };
            assert_eq!(change.disposition, expected);
            assert_eq!(change.before.as_deref(), Some("127.0.0.1:8080:80/tcp"));
            assert_eq!(change.after.as_deref(), Some("127.0.0.1:8080:3000/tcp"));
        }
        let mut saved = config.clone();
        saved.spec.network.ports = target;
        let pending = ModificationPlanner::new(
            "ports".into(),
            SandboxStatus::Running,
            &saved,
            Some(&config),
            LiveControl::default(),
            &patch,
            ModificationPolicy::Restart,
        )
        .build();
        assert!(pending.requires_restart());
    }

    #[test]
    fn port_plans_match_host_dual_stack_bind_conflicts() {
        // Use the host's actual socket defaults, just as the publisher does.
        if std::net::TcpListener::bind("[::1]:0").is_err() {
            eprintln!("IPv6 unavailable; dual-stack bind check skipped");
            return;
        }
        for protocol in [PortProtocol::Tcp, PortProtocol::Udp] {
            let (kind, socket_protocol) = match protocol {
                PortProtocol::Tcp => (Type::STREAM, Protocol::TCP),
                PortProtocol::Udp => (Type::DGRAM, Protocol::UDP),
            };
            for bind in ["::", "::1"] {
                let listener = Socket::new(Domain::IPV6, kind, Some(socket_protocol)).unwrap();
                let address = SocketAddr::new(bind.parse().unwrap(), 0);
                listener.bind(&address.into()).unwrap();
                if protocol == PortProtocol::Tcp {
                    listener.listen(1).unwrap();
                }
                let host = listener.local_addr().unwrap().as_socket().unwrap().port();
                let probe = Socket::new(Domain::IPV4, kind, Some(socket_protocol)).unwrap();
                let conflicts = match probe.bind(&SocketAddr::from(([127, 0, 0, 1], host)).into()) {
                    Ok(()) => false,
                    Err(error) => {
                        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
                        true
                    }
                };
                let mut config = SandboxConfig::default();
                config.spec.network.ports = vec![PublishedPortSpec {
                    host_bind: bind.into(),
                    ..port(host, 80, protocol)
                }];
                for nested in [false, true] {
                    let mapping = port(host, 3000, protocol);
                    let patch = if nested {
                        SandboxModificationPatch {
                            network: Some(microsandbox_types::modify::NetworkModification {
                                ports_add: Some(vec![mapping]),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }
                    } else {
                        SandboxModificationPatch {
                            ports: vec![mapping],
                            ..Default::default()
                        }
                    };
                    let plan = ModificationPlanner::new(
                        "dual-stack".into(),
                        SandboxStatus::Running,
                        &config,
                        Some(&config),
                        LiveControl::default(),
                        &patch,
                        ModificationPolicy::Restart,
                    )
                    .build();
                    assert_eq!(
                        !plan.conflicts.is_empty(),
                        conflicts,
                        "nested={nested}, bind={bind}, protocol={protocol:?}: {:?}",
                        plan.conflicts
                    );
                    assert_eq!(plan.validate_apply_supported().is_err(), conflicts);
                }
            }
        }
    }

    #[test]
    fn port_plan_uses_requested_network_enablement() {
        for (saved_enabled, requested_enabled, rejected) in [
            (false, Some(true), false),
            (true, Some(false), true),
            (false, None, true),
            (true, None, false),
        ] {
            let mut config = SandboxConfig::default();
            config.spec.network.enabled = saved_enabled;
            config.spec.network.ports = vec![port(8081, 81, PortProtocol::Tcp)];
            for operation in ["upsert", "add", "replace", "remove", "clear"] {
                let mut network = microsandbox_types::modify::NetworkModification {
                    enabled: requested_enabled,
                    ..Default::default()
                };
                let mut patch = SandboxModificationPatch::default();
                match operation {
                    "upsert" => patch.ports.push(port(8080, 80, PortProtocol::Tcp)),
                    "add" => network.ports_add = Some(vec![port(8080, 80, PortProtocol::Tcp)]),
                    "replace" => {
                        network.ports_replace = Some(vec![port(8080, 80, PortProtocol::Tcp)])
                    }
                    "remove" => network.ports_remove = Some(config.spec.network.ports.clone()),
                    "clear" => network.ports_replace = Some(Vec::new()),
                    _ => unreachable!(),
                }
                patch.network = Some(network);
                let plan = ModificationPlanner::new(
                    "ports".into(),
                    SandboxStatus::Running,
                    &config,
                    Some(&config),
                    LiveControl::default(),
                    &patch,
                    ModificationPolicy::Restart,
                )
                .build();
                assert_eq!(
                    !plan.conflicts.is_empty(),
                    rejected && matches!(operation, "upsert" | "add" | "replace"),
                    "{operation}: saved={saved_enabled}, requested={requested_enabled:?}: {:?}",
                    plan.conflicts,
                );
            }
        }
    }

    #[test]
    fn port_plan_rejects_invalid_and_overlapping_requests() {
        let mut config = SandboxConfig::default();
        config.spec.network.enabled = true;
        config.spec.network.ports = vec![port(8080, 80, PortProtocol::Tcp)];
        let missing = PublishedPortKey {
            host_bind: "127.0.0.1".into(),
            host_port: 9999,
            protocol: PortProtocol::Tcp,
        };
        for patch in [
            SandboxModificationPatch {
                ports: vec![port(8080, 3000, PortProtocol::Tcp)],
                network: Some(microsandbox_types::modify::NetworkModification {
                    ports_replace: Some(Vec::new()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            SandboxModificationPatch {
                ports: vec![port(0, 80, PortProtocol::Tcp)],
                ..Default::default()
            },
            SandboxModificationPatch {
                ports: vec![PublishedPortSpec {
                    host_bind: "0.0.0.0".into(),
                    ..port(8080, 3000, PortProtocol::Tcp)
                }],
                ..Default::default()
            },
            SandboxModificationPatch {
                ports_remove: vec![missing],
                ..Default::default()
            },
            SandboxModificationPatch {
                ports: vec![port(8080, 3000, PortProtocol::Tcp)],
                ports_remove: vec![PublishedPortKey {
                    host_bind: "127.0.0.1".into(),
                    host_port: 8080,
                    protocol: PortProtocol::Tcp,
                }],
                ..Default::default()
            },
        ] {
            let plan = ModificationPlanner::new(
                "ports".into(),
                SandboxStatus::Running,
                &config,
                Some(&config),
                LiveControl::default(),
                &patch,
                ModificationPolicy::Restart,
            )
            .build();
            assert!(!plan.conflicts.is_empty());
            assert!(plan.validate_apply_supported().is_err());
        }
    }

    #[tokio::test]
    async fn port_apply_persists_updates_and_conflicts_leave_config_unchanged() {
        let temp = tempfile::tempdir().unwrap();
        let backend: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let mut config = SandboxConfig::default();
        config.spec.name = "ports".into();
        config.spec.network.enabled = true;
        let pools = backend.as_local().unwrap().db().await.unwrap();
        sandbox::ActiveModel {
            name: Set("ports".into()),
            config: Set(serde_json::to_string(&config).unwrap()),
            status: Set(SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();

        // A real occupied endpoint must prevent persistence, including unrelated fields.
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = occupied.local_addr().unwrap().port();
        let request = SandboxModificationBuilder::new(backend.clone(), "ports")
            .port_mapping(port(host, 80, PortProtocol::Tcp))
            .label("should", "not persist");
        assert!(
            !request
                .clone()
                .dry_run()
                .await
                .unwrap()
                .conflicts
                .is_empty()
        );
        let nested = SandboxModificationBuilder::new(backend.clone(), "ports")
            .network(|network| network.add_port(port(host, 80, PortProtocol::Tcp)));
        assert!(!nested.dry_run().await.unwrap().conflicts.is_empty());
        assert!(request.clone().apply().await.is_err());
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "ports")
            .await
            .unwrap();
        assert!(handle.config().unwrap().spec.network.ports.is_empty());
        assert!(handle.config().unwrap().spec.labels.is_empty());
        drop(occupied);

        request.apply().await.unwrap();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "ports")
            .await
            .unwrap();
        assert_eq!(
            handle.config().unwrap().spec.network.ports[0].guest_port,
            80
        );
        SandboxModificationBuilder::new(backend.clone(), "ports")
            .port_mapping(port(host, 3000, PortProtocol::Tcp))
            .apply()
            .await
            .unwrap();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "ports")
            .await
            .unwrap();
        assert_eq!(
            handle.config().unwrap().spec.network.ports[0].guest_port,
            3000
        );
        SandboxModificationBuilder::new(backend.clone(), "ports")
            .remove_port(PublishedPortKey {
                host_bind: "127.0.0.1".into(),
                host_port: host,
                protocol: PortProtocol::Tcp,
            })
            .apply()
            .await
            .unwrap();
        let handle = backend
            .sandbox_ops()
            .get(backend.clone(), "ports")
            .await
            .unwrap();
        assert!(handle.config().unwrap().spec.network.ports.is_empty());
    }

    #[tokio::test]
    async fn preflight_accepts_own_listener_but_rejects_new_occupied_udp_endpoint() {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut config = SandboxConfig::default();
        config.spec.network.ports = vec![port(
            tcp.local_addr().unwrap().port(),
            80,
            PortProtocol::Tcp,
        )];
        let temp = tempfile::tempdir().unwrap();
        let backend = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let mut builder = SandboxModificationBuilder::new(backend, "preflight");
        // No port edit means no bind probes, even with an occupied saved endpoint.
        builder
            .preflight_ports(&config, Some(&config), SandboxStatus::Stopped)
            .unwrap();
        builder.patch = SandboxModificationPatch {
            ports: vec![port(
                tcp.local_addr().unwrap().port(),
                3000,
                PortProtocol::Tcp,
            )],
            ..Default::default()
        };
        for status in [SandboxStatus::Running, SandboxStatus::Paused] {
            builder
                .preflight_ports(&config, Some(&config), status)
                .unwrap();
        }
        builder.patch.ports.push(port(
            udp.local_addr().unwrap().port(),
            53,
            PortProtocol::Udp,
        ));
        assert!(
            builder
                .preflight_ports(&config, Some(&config), SandboxStatus::Running)
                .is_err()
        );
    }
}
