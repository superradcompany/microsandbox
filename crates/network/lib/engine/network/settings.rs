//! Prepare host networking changes before publishing them to the packet loop.

use std::io;
use std::mem;
use std::sync::Arc;
use std::time::Duration;

use ipnetwork::Ipv6Network;
use microsandbox_types::modify::NetworkModification;
use microsandbox_types::{DeploymentProfile, HttpConfig, SecretViolationAction, TlsConfig};
use tokio::sync::watch;

use super::{DEFAULT_MULTI_TENANT_MAX_TCP_CONNECTIONS, DEFAULT_MULTI_TENANT_MAX_UDP_CONNECTIONS};
use crate::config::{ConnectionLimit, DnsConfig, ResolvedNetworkConfig};
use crate::engine::dns::{DnsConfigHandle, forwarder::PreparedResolver};
use crate::engine::tls::host_cas::collect_host_cas;
use crate::engine::tls::state::TlsState;
use crate::netstack::shared::SharedState;
use crate::policy::{NetworkPolicy, NetworkPolicyHandle};
use crate::proxy::{OutboundProxy, ResolvedOutboundProxy, ResolvedProxyCredentials};
use crate::secrets::handle::SecretsHandle;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host settings shared by the control executor and packet loop.
#[derive(Clone)]
pub struct NetworkSettingsHandle {
    active: watch::Sender<Arc<NetworkSettings>>,
    dns: DnsConfigHandle,
    shared: Arc<SharedState>,
    secrets: SecretsHandle,
    profile: DeploymentProfile,
    policy: NetworkPolicyHandle,
}

/// Certificate material the guest must trust for the current host settings.
///
/// Each field is a complete PEM bundle; `None` means the guest should trust nothing for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuestTrust {
    /// Interception CA, present while TLS interception is enabled.
    pub interception_ca: Option<String>,
    /// Host CA bundle, present while host CAs are shared with the guest.
    pub host_cas: Option<String>,
}

#[derive(Clone, Default)]
pub(crate) struct NetworkSettings {
    pub(crate) dns: DnsConfig,
    pub(crate) trust: GuestTrust,
    pub(crate) tls: TlsConfig,
    pub(crate) http: HttpConfig,
    pub(crate) interception: Option<Arc<TlsState>>,
    pub(crate) proxy: Option<Arc<ResolvedOutboundProxy>>,
    pub(crate) strict: bool,
    pub(crate) tcp: Option<ConnectionLimit>,
    pub(crate) udp: Option<ConnectionLimit>,
    pub(crate) inbound: Option<ConnectionLimit>,
}

/// Validated settings ready to publish after other fallible control work succeeds.
pub struct PreparedNetworkSettings {
    handle: NetworkSettingsHandle,
    next: NetworkSettings,
    dns: Option<PreparedResolver>,
    prefixes: Option<Vec<Ipv6Network>>,
    violation: Option<SecretViolationAction>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetworkSettingsHandle {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        config: &ResolvedNetworkConfig,
        interception: Option<Arc<TlsState>>,
        dns: DnsConfigHandle,
        shared: Arc<SharedState>,
        secrets: SecretsHandle,
        profile: DeploymentProfile,
        policy: NetworkPolicyHandle,
    ) -> Self {
        let proxy = config.outbound_proxy().cloned().map(Arc::new);
        let config = config.config();
        let trust = GuestTrust {
            interception_ca: interception.as_ref().map(|tls| pem_text(tls.ca_cert_pem())),
            host_cas: config
                .trust_host_cas
                .then(collect_host_cas)
                .flatten()
                .map(pem_text),
        };
        let active = watch::Sender::new(Arc::new(NetworkSettings {
            dns: config.dns.clone(),
            trust,
            tls: config.tls.clone(),
            http: config.http.clone(),
            interception,
            proxy,
            strict: config.strict,
            tcp: config.max_tcp_connections,
            udp: config.max_udp_connections,
            inbound: config.max_inbound_tcp_connections,
        }));
        policy.set_initial_strict(config.strict);
        Self {
            active,
            dns,
            shared,
            secrets,
            profile,
            policy,
        }
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<Arc<NetworkSettings>> {
        self.active.subscribe()
    }

    /// Wait until the packet loop has snapshotted and enforced the latest published change.
    pub fn wait_for_enforcement(&self, timeout: Duration) -> bool {
        let target = self.shared.published_enforcement_gen();
        self.shared.proxy_wake.wake();
        self.shared.wait_for_enforcement(target, timeout)
    }

    /// Certificate material the guest trusts for the published settings.
    ///
    /// At boot this is the material written into the guest's bootstrap.
    pub fn guest_trust(&self) -> GuestTrust {
        self.active.borrow().trust.clone()
    }

    /// Prepare a sparse edit against the running settings. The caller serializes
    /// this operation through publication, including any simultaneous port changes.
    pub async fn prepare(
        &self,
        patch: &NetworkModification,
        credentials: Option<ResolvedProxyCredentials>,
    ) -> io::Result<PreparedNetworkSettings> {
        let mut next = (**self.active.borrow()).clone();
        let multi = self.profile == DeploymentProfile::MultiTenant;
        if multi {
            patch
                .validate_multi_tenant(&self.shared.active_nat64_prefixes())
                .map_err(|message| io::Error::new(io::ErrorKind::PermissionDenied, message))?;
        }
        if let Some(proxy) = &patch.outbound_proxy {
            let configured: Option<OutboundProxy> =
                serde_json::from_value(serde_json::to_value(proxy)?)?;
            next.proxy = ResolvedOutboundProxy::build(configured.as_ref(), credentials)
                .map_err(io::Error::other)?
                .map(Arc::new);
        } else if credentials.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy credentials require a proxy update",
            ));
        }
        if let Some(tls) = &patch.tls {
            tls.apply_to(&mut next.tls);
            if !next.tls.enabled && self.secrets.load().has_tls_identity_secrets() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TLS interception is required by the configured secrets",
                ));
            }
            next.interception = match (&next.interception, next.tls.enabled) {
                (_, false) => None,
                (Some(active), true)
                    if tls
                        .intercept_ca
                        .as_ref()
                        .is_none_or(|ca| ca.cert_path.is_none() && ca.key_path.is_none()) =>
                {
                    Some(Arc::new(
                        active
                            .reconfigured(next.tls.clone())
                            .map_err(|error| io::Error::other(error.to_string()))?,
                    ))
                }
                _ => Some(Arc::new(
                    TlsState::new(next.tls.clone(), self.secrets.clone())
                        .map_err(io::Error::other)?,
                )),
            };
        }
        if let Some(http) = &patch.http {
            http.apply_to(&mut next.http);
        }
        if let Some(trust) = patch.trust_host_cas {
            // An explicit edit re-reads the host store, refreshing a bundle captured at boot.
            next.trust.host_cas = trust.then(collect_host_cas).flatten().map(pem_text);
        }
        next.trust.interception_ca = next
            .interception
            .as_ref()
            .map(|tls| pem_text(tls.ca_cert_pem()));
        if let Some(strict) = patch.strict {
            next.strict = strict;
        }
        if let Some(limit) = patch.max_tcp_connections {
            next.tcp = limit.map(ConnectionLimit::from).or_else(|| {
                multi.then_some(ConnectionLimit::Limited(
                    DEFAULT_MULTI_TENANT_MAX_TCP_CONNECTIONS,
                ))
            });
        }
        if let Some(limit) = patch.max_udp_connections {
            next.udp = limit.map(ConnectionLimit::from).or_else(|| {
                multi.then_some(ConnectionLimit::Limited(
                    DEFAULT_MULTI_TENANT_MAX_UDP_CONNECTIONS,
                ))
            });
        }
        if let Some(limit) = patch.max_inbound_tcp_connections {
            next.inbound = limit.map(ConnectionLimit::from);
        }
        if patch.tcp_accept_queue_size.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "network.tcp_accept_queue_size cannot change while the sandbox is running",
            ));
        }
        if patch
            .nat64_prefixes
            .iter()
            .flatten()
            .any(|p| p.prefix() != 96)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NAT64 prefixes must be IPv6 /96 networks",
            ));
        }
        let dns = if let Some(edit) = &patch.dns {
            if let Some(names) = &edit.nameservers {
                next.dns.nameservers = names
                    .iter()
                    .map(|name| name.parse())
                    .collect::<Result<_, _>>()
                    .map_err(io::Error::other)?;
            }
            if let Some(timeout) = edit.query_timeout_ms {
                next.dns.query_timeout_ms = timeout;
            }
            if let Some(rebind) = edit.rebind_protection {
                next.dns.rebind_protection = rebind;
            }
            Some(self.dns.prepare(next.dns.clone()).await?)
        } else {
            None
        };
        Ok(PreparedNetworkSettings {
            handle: self.clone(),
            next,
            dns,
            prefixes: patch.nat64_prefixes.clone(),
            violation: patch.secret_violation_action.clone(),
        })
    }
}

impl PreparedNetworkSettings {
    /// Certificate material the guest must trust once these settings are published.
    pub fn guest_trust(&self) -> &GuestTrust {
        &self.next.trust
    }

    /// Certificate to install in the guest when changing interception trust.
    pub fn ca_cert_pem(&self) -> Option<Vec<u8>> {
        self.next.interception.as_ref().map(|tls| tls.ca_cert_pem())
    }

    /// Publish the prepared settings. Existing TCP relays keep their upstream.
    pub fn publish(self) {
        self.publish_with_policy(None);
    }

    /// Publish prepared settings and an optional replacement policy under one lock
    /// so DNS, secret violation handling, `strict`, NAT64, HTTP, settings, and policy
    /// advance atomically together.
    pub fn publish_with_policy(self, policy: Option<NetworkPolicy>) {
        let next_strict = self.next.strict;
        let next_settings = Arc::new(self.next);
        let next_policy = policy.map(Arc::new);
        let previous_policy = {
            let mut active = self.handle.policy.write_guard();
            if let Some(dns) = self.dns {
                dns.publish();
            }
            if let Some(action) = self.violation {
                self.handle.secrets.set_violation_action(action);
            }
            let recheck_prefixes = self.prefixes.is_some();
            if let Some(prefixes) = self.prefixes {
                self.handle.shared.replace_nat64_prefixes(prefixes);
            }
            self.handle
                .shared
                .replace_http_config(next_settings.http.clone());
            self.handle.active.send_replace(next_settings);
            active.strict = next_strict;
            let previous = if let Some(policy) = next_policy {
                Some(mem::replace(&mut active.policy, policy))
            } else if recheck_prefixes {
                let refreshed = Arc::new((*active.policy).clone());
                Some(mem::replace(&mut active.policy, refreshed))
            } else {
                None
            };
            active.generation = self.handle.policy.bump_generation();
            self.handle.shared.advance_enforcement_gen();
            previous
        };
        drop(previous_policy);
        self.handle.shared.proxy_wake.wake();
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// PEM is ASCII; keep the bytes intact when they are.
fn pem_text(pem: Vec<u8>) -> String {
    String::from_utf8(pem)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        EnvNetworkSecretResolver, MultiTenantConfig, NetworkConfig, PortProtocol, PublishedPort,
    };
    use crate::network::SmoltcpNetwork;

    #[tokio::test]
    async fn bypass_update_keeps_the_running_interception_ca() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut config = NetworkConfig::default();
        config.tls.enabled = true;
        let network = SmoltcpNetwork::new(
            config.resolve(&EnvNetworkSecretResolver).unwrap(),
            1,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
        )
        .unwrap();
        let settings = network.settings_handle();
        let before = network.ca_cert_pem().unwrap();
        let patch = NetworkModification {
            tls: Some(microsandbox_types::modify::TlsModification {
                bypass: Some(vec!["downloads.example.com".into()]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let prepared = settings.prepare(&patch, None).await.unwrap();
        assert!(Arc::ptr_eq(
            &settings
                .active
                .borrow()
                .interception
                .as_ref()
                .unwrap()
                .intercept_ca,
            &prepared.next.interception.as_ref().unwrap().intercept_ca
        ));
        assert_eq!(prepared.ca_cert_pem().unwrap(), before);
        prepared.publish();
        assert!(
            settings
                .active
                .borrow()
                .interception
                .as_ref()
                .unwrap()
                .should_bypass("downloads.example.com")
        );
    }

    #[tokio::test]
    async fn multi_tenant_live_edits_preserve_host_network_controls() {
        let config = NetworkConfig::default()
            .resolve(&EnvNetworkSecretResolver)
            .unwrap();
        let network = SmoltcpNetwork::new(
            config,
            0,
            DeploymentProfile::MultiTenant,
            &MultiTenantConfig::default(),
        )
        .unwrap();
        let settings = network.settings_handle();
        let proxy = NetworkModification {
            outbound_proxy: Some(Some(microsandbox_types::OutboundProxy::Socks4 {
                address: "127.0.0.1:1080".into(),
                user_id: None,
            })),
            ..Default::default()
        };
        let result = settings.prepare(&proxy, None).await;
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        let port = PublishedPort {
            host_bind: "127.0.0.1".parse().unwrap(),
            host_port: 0,
            guest_port: 80,
            protocol: PortProtocol::Tcp,
        };
        let err = network
            .port_publisher_handle()
            .replace(&[port])
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let backlog = NetworkModification {
            tcp_accept_queue_size: Some(Some(2048)),
            ..Default::default()
        };
        assert_eq!(
            settings.prepare(&backlog, None).await.err().unwrap().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[tokio::test]
    async fn publish_with_policy_exposes_strict_and_policy_atomically() {
        let config = NetworkConfig {
            strict: false,
            policy: NetworkPolicy::none(),
            ..NetworkConfig::default()
        }
        .resolve(&EnvNetworkSecretResolver)
        .unwrap();
        let network = SmoltcpNetwork::new(
            config,
            0,
            DeploymentProfile::default(),
            &MultiTenantConfig::default(),
        )
        .unwrap();
        let settings = network.settings_handle();
        let policy = network.network_policy_handle();
        let mut updates = settings.subscribe();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_reader = Arc::clone(&stop);
        let policy_reader = policy.clone();

        let reader = std::thread::spawn(move || {
            let mut current_settings = updates.borrow_and_update().clone();
            while !stop_reader.load(std::sync::atomic::Ordering::Relaxed) {
                let (snapshot_policy, snapshot_strict) = {
                    let guard = policy_reader.read_guard();
                    if updates.has_changed().unwrap_or(false) {
                        current_settings = updates.borrow_and_update().clone();
                    }
                    (Arc::clone(&guard.policy), guard.strict)
                };
                // Every published state keeps `default_egress.is_allow() == strict`.
                assert_eq!(
                    snapshot_policy.default_egress.is_allow(),
                    current_settings.strict,
                    "observed torn policy/strict snapshot"
                );
                assert_eq!(
                    snapshot_policy.default_egress.is_allow(),
                    snapshot_strict,
                    "observed torn enforcement snapshot"
                );
            }
        });

        for step in 0..200 {
            let enable = step % 2 == 1;
            let patch = NetworkModification {
                strict: Some(enable),
                ..Default::default()
            };
            let prepared = settings.prepare(&patch, None).await.unwrap();
            let next_policy = if enable {
                NetworkPolicy::allow_all()
            } else {
                NetworkPolicy::none()
            };
            prepared.publish_with_policy(Some(next_policy));
        }

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        reader.join().unwrap();
    }

    #[tokio::test]
    async fn enforcement_barrier_waits_for_poll_loop_acknowledgement() {
        let mut network = SmoltcpNetwork::new(
            ResolvedNetworkConfig::new(NetworkConfig::default(), None),
            1,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
        )
        .unwrap();
        let policy = network.network_policy_handle();
        let settings = network.settings_handle();
        let shared = network.shared.clone();

        // Start the packet loop and flood the ingress queue beyond one batch.
        network.start(tokio::runtime::Handle::current()).unwrap();
        for _ in 0..200 {
            let _ = shared.tx_ring.push(vec![0u8; 64]);
        }
        shared.tx_wake.wake();

        // Publish a combined settings + policy update and assert the barrier
        // confirms the packet loop observed and enforced the generation promptly.
        let patch = NetworkModification {
            strict: Some(true),
            ..Default::default()
        };
        let prepared = settings.prepare(&patch, None).await.unwrap();
        prepared.publish_with_policy(Some(NetworkPolicy::none()));
        assert!(settings.wait_for_enforcement(Duration::from_secs(2)));
        assert!(policy.wait_for_enforcement(Duration::from_secs(2)));

        let snapshot = policy.load_snapshot();
        assert!(snapshot.strict);
        assert!(snapshot.policy.default_egress.is_deny());

        // A starting, stalled, or exited packet loop must NOT report enforcement confirmed.
        let stalled_shared = Arc::new(SharedState::new(16));
        stalled_shared.mark_enforcement_loop_starting();
        let target_gen = stalled_shared.advance_enforcement_gen();
        assert!(
            !stalled_shared.wait_for_enforcement(target_gen, Duration::from_millis(15)),
            "attached loop still starting or awaiting activation must not report success"
        );
        stalled_shared.begin_enforcement_loop();
        assert!(
            !stalled_shared.wait_for_enforcement(target_gen, Duration::from_millis(15)),
            "stalled loop must time out instead of reporting success"
        );
        stalled_shared.end_enforcement_loop();
        assert!(
            !stalled_shared.wait_for_enforcement(target_gen, Duration::from_millis(15)),
            "exited loop must not report unconfirmed generation as enforced"
        );
    }
}
