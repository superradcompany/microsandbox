//! Runtime-owned live network modification and guest TLS trust updates.

#[cfg(all(feature = "net", unix))]
use std::ffi::CString;
#[cfg(feature = "net")]
use std::fs::{self, File, OpenOptions};
#[cfg(feature = "net")]
use std::io::{self, Error, ErrorKind, Read, Write};
#[cfg(all(feature = "net", unix))]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(all(feature = "net", unix))]
use std::os::unix::ffi::OsStrExt;
#[cfg(all(feature = "net", unix))]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(feature = "net")]
use std::path::Path;
#[cfg(all(feature = "net", not(unix)))]
use std::path::PathBuf;
#[cfg(feature = "net")]
use std::sync::Arc;
#[cfg(feature = "net")]
use std::time::Duration;

#[cfg(feature = "net")]
use microsandbox_network::config::{PortProtocol as EnginePortProtocol, PublishedPort};
#[cfg(feature = "net")]
use microsandbox_network::network::{GuestTrust, NetworkSettingsHandle};
#[cfg(feature = "net")]
use microsandbox_network::policy::{NetworkPolicy as EngineNetworkPolicy, NetworkPolicyHandle};
#[cfg(feature = "net")]
use microsandbox_network::ports::PortPublisherHandle;
#[cfg(feature = "net")]
use microsandbox_network::proxy::{
    ResolvedHttpConnectCredentials, ResolvedProxyCredentials, ResolvedSocks5Credentials,
};
#[cfg(feature = "net")]
use microsandbox_protocol::codec;
use microsandbox_protocol::control::{ControlError, NetworkModify, NetworkModifyResult};
#[cfg(feature = "net")]
use microsandbox_protocol::control::{ErrorEffect, NETWORK_MODIFY_REPLY_BYTES, SecretValue};
#[cfg(feature = "net")]
use microsandbox_protocol::core::{TlsTrustError, TlsTrustUpdate};
#[cfg(feature = "net")]
use microsandbox_protocol::message::{Message, MessageType};
#[cfg(feature = "net")]
use microsandbox_protocol::wire::Envelope;
#[cfg(feature = "net")]
use microsandbox_types::modify::NetworkModification;
#[cfg(feature = "net")]
use microsandbox_types::{
    NetworkPolicy, NetworkSpec, OutboundProxy, PortProtocol, PublishedPortSpec,
};
#[cfg(feature = "net")]
use rand::Rng as _;
#[cfg(feature = "net")]
use rustls::pki_types::{CertificateDer, pem::PemObject};
#[cfg(feature = "net")]
use serde_json::Value;
#[cfg(feature = "net")]
use sha2::{Digest as _, Sha256};

use super::RuntimeControlExecutor;
use crate::control::RuntimeLifecycle;
use crate::retention::RetentionTransition;
#[cfg(feature = "net")]
use crate::runner::workload_control::{TLS_TRUST_ATTEMPT, WORKLOAD_CONTROL_ID};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Runtime-directory folder mounted into the guest at `/.msb/tls`.
#[cfg(feature = "net")]
pub(super) const GUEST_TLS_DIR: &str = "tls";

/// Raw interception CA bundle published at `/.msb/tls/ca.pem`.
#[cfg(feature = "net")]
const GUEST_TLS_CA_FILE: &str = "ca.pem";

/// Raw host CA bundle published at `/.msb/tls/host-cas.pem`.
#[cfg(feature = "net")]
const GUEST_TLS_HOST_CAS_FILE: &str = "host-cas.pem";

/// Upper bound for one guest trust-store update, including the guest's store rebuild.
#[cfg(feature = "net")]
const GUEST_TRUST_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum size of one raw trust bundle read back from the guest-shared directory.
#[cfg(feature = "net")]
const MAX_GUEST_TRUST_FILE_BYTES: usize = 8 * 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Raw trust bundles shared with the guest; `None` means the file is absent.
#[cfg(feature = "net")]
struct GuestTrustFiles {
    ca: Option<Vec<u8>>,
    host_cas: Option<Vec<u8>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "net")]
impl GuestTrustFiles {
    /// Read both bundles as the guest currently sees them without following guest-controlled links.
    fn read(dir: &Path) -> io::Result<Self> {
        let Some(pinned) = open_guest_tls_dir(dir, false)? else {
            return Ok(Self {
                ca: None,
                host_cas: None,
            });
        };

        Ok(Self {
            ca: read_guest_trust_file(&pinned, GUEST_TLS_CA_FILE)?,
            host_cas: read_guest_trust_file(&pinned, GUEST_TLS_HOST_CAS_FILE)?,
        })
    }

    /// Replace each bundle via an exclusive temp file and rename inside the pinned directory
    /// so guest-planted symlinks can never redirect host writes.
    fn write(&self, dir: &Path) -> io::Result<()> {
        let pinned = open_guest_tls_dir(dir, true)?.ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                "guest trust directory could not be opened",
            )
        })?;

        for (name, contents) in [
            (GUEST_TLS_CA_FILE, &self.ca),
            (GUEST_TLS_HOST_CAS_FILE, &self.host_cas),
        ] {
            match contents {
                Some(contents) => write_guest_trust_file(&pinned, name, contents)?,
                None => remove_guest_trust_file(&pinned, name)?,
            }
        }

        Ok(())
    }
}

impl RuntimeControlExecutor {
    /// Attach the policy handle shared with the network engine.
    #[cfg(feature = "net")]
    pub(crate) fn with_network_policy(
        mut self,
        network_policy: Option<NetworkPolicyHandle>,
    ) -> Self {
        self.network_policy = network_policy;
        self
    }

    /// Attach the listener control shared with the network engine.
    #[cfg(feature = "net")]
    pub(crate) fn with_network_ports(mut self, ports: Option<PortPublisherHandle>) -> Self {
        self.network_ports = ports;
        self
    }

    /// Attach the engine-settings control shared with the network engine.
    #[cfg(feature = "net")]
    pub(crate) fn with_network_settings(mut self, settings: Option<NetworkSettingsHandle>) -> Self {
        self.network_settings = settings;
        self
    }

    /// Whether this runtime serves `control.network.modify`.
    ///
    /// Port readiness is checked per request, since the guest address can arrive later.
    pub(crate) fn network_modify_supported(&self) -> bool {
        #[cfg(feature = "net")]
        {
            self.network_policy.is_some()
                && self.network_ports.is_some()
                && self.network_settings.is_some()
        }
        #[cfg(not(feature = "net"))]
        {
            false
        }
    }

    /// Whether `control.network.modify` can also change what the guest trusts.
    pub(crate) fn network_guest_trust_supported(&self) -> bool {
        #[cfg(feature = "net")]
        {
            self.network_settings.is_some()
                && self
                    .signal_workload
                    .guest_supports(MessageType::TlsTrustUpdate)
        }
        #[cfg(not(feature = "net"))]
        {
            false
        }
    }

    /// Apply one network modification while excluding lifecycle transitions and resident pause.
    ///
    /// Every check, reply bound, and resolver build completes before any state changes. When
    /// the guest's trust changes, it receives its exact new trust next and gets its old trust
    /// back if listener replacement then fails. Listener replacement is all-or-nothing and is
    /// the last fallible step; settings and policy publication that follow it cannot fail.
    /// A rejected request changes nothing unless its error says the effect is unknown, in
    /// which case a restart restores the saved configuration.
    pub(crate) fn modify_network(
        &self,
        request: NetworkModify,
        reply_limit: u32,
    ) -> Result<NetworkModifyResult, ControlError> {
        let mut state = self.state.lock().unwrap();
        if state.lifecycle != RuntimeLifecycle::Running || state.user_pause.is_some() {
            return Err(ControlError::rejected(
                "runtime_busy",
                "network settings cannot change during a lifecycle transition or resident pause",
            ));
        }
        if state.retention.record().pending == Some(RetentionTransition::Start) {
            return Err(ControlError::rejected(
                "runtime_busy",
                "runtime activation has not confirmed its configuration",
            ));
        }

        #[cfg(feature = "net")]
        {
            if state.guest_trust_uncertain {
                return Err(ControlError::rejected(
                    "guest_trust_unknown",
                    "restart the sandbox to reconcile guest trust before further live network changes",
                ));
            }

            let NetworkModify {
                mut modification,
                outbound_proxy_password,
            } = request;
            check_live_network_modification(&modification)?;

            let policy = modification.replace.take();
            let ports = modification.ports_replace.take();
            let settings = modification.has_settings_changes();
            if policy.is_none() && ports.is_none() && !settings {
                if outbound_proxy_password.is_some() {
                    return Err(ControlError::rejected(
                        "invalid_modification",
                        "a proxy password requires an outbound proxy change",
                    ));
                }
                return Ok(NetworkModifyResult::default());
            }

            // Every requested section must be served before any section is prepared.
            let policy_handle = match &policy {
                Some(_) => Some(self.network_policy.as_ref().ok_or_else(|| {
                    ControlError::rejected(
                        "unsupported_feature",
                        "runtime has no live network policy",
                    )
                })?),
                None => None,
            };
            let ports_handle = match &ports {
                Some(_)
                    if self
                        .network_ports
                        .as_ref()
                        .is_some_and(|ports| ports.is_ready()) =>
                {
                    self.network_ports.as_ref()
                }
                Some(_) => {
                    return Err(ControlError::rejected(
                        "unsupported_feature",
                        "runtime has no live port publisher",
                    ));
                }
                None => None,
            };
            let settings_handle = match settings {
                true => Some(self.network_settings.as_ref().ok_or_else(|| {
                    ControlError::rejected(
                        "unsupported_feature",
                        "runtime has no live network settings",
                    )
                })?),
                false => None,
            };

            let policy = policy.map(live_network_policy).transpose()?;
            let mappings = ports.as_deref().map(live_port_mappings).transpose()?;
            let credentials = proxy_credentials(&modification, outbound_proxy_password)?;

            // The normalized reply must fit before anything changes traffic.
            let result = NetworkModifyResult {
                policy: policy.as_ref().map(|policy| {
                    serde_json::from_value(
                        serde_json::to_value(policy).expect("serializable policy"),
                    )
                    .expect("network policy matches shared types")
                }),
                ports,
                settings,
            };
            validate_network_modify_reply(&result, reply_limit)?;

            let Some(next_revision) = state.revision.checked_add(1) else {
                state.lifecycle = RuntimeLifecycle::Retiring;
                return Err(ControlError::rejected(
                    "revision_exhausted",
                    "runtime mutation revision is exhausted",
                ));
            };

            // Fallible preparation: nothing below is visible to traffic until publication.
            // The executor lock serializes this whole operation, as the engine requires.
            let prepared = settings_handle
                .map(|handle| {
                    self.signal_runtime
                        .block_on(handle.prepare(&modification, credentials))
                        .map_err(|error| {
                            ControlError::rejected(
                                "settings_update_rejected",
                                format!("network settings were not changed: {error}"),
                            )
                        })
                })
                .transpose()?;

            // Changing interception or shared host CAs changes what the guest must trust.
            let trust = match (settings_handle, &prepared) {
                (Some(handle), Some(prepared)) => {
                    let before = handle.guest_trust();
                    let after = prepared.guest_trust().clone();
                    (before != after).then_some((before, after))
                }
                _ => None,
            };
            if trust.is_some() && !self.network_guest_trust_supported() {
                return Err(ControlError::rejected(
                    "unsupported_feature",
                    "the guest agent cannot update its trusted certificates while running; restart to apply this TLS change",
                ));
            }

            // Derive the checkpoint CA fingerprint before mutating guest trust or listeners.
            let next_intercept_ca_sha256 = prepared
                .as_ref()
                .map(|prepared| {
                    prepared
                        .ca_cert_pem()
                        .map(|ca_pem| {
                            let der = CertificateDer::from_pem_slice(&ca_pem).map_err(|error| {
                                ControlError::rejected(
                                    "settings_update_rejected",
                                    format!("invalid active interception CA certificate: {error}"),
                                )
                            })?;
                            Ok(hex::encode(Sha256::digest(der.as_ref())))
                        })
                        .transpose()
                })
                .transpose()?;

            let previous_source = state
                .retention
                .record()
                .confirmed
                .as_ref()
                .filter(|confirmed| confirmed.owner == state.retention.record().owner)
                .and_then(|confirmed| confirmed.source.clone());
            let next_source = previous_source.clone().and_then(|source| {
                retained_source_after_network_modify(source, &modification, &result)
            });

            if let Err(error) = state.retention.begin_modify() {
                return Err(ControlError::rejected(
                    "configuration_not_applied",
                    format!(
                        "change refused before application: cannot record configuration transition: {error}"
                    ),
                ));
            }

            // The guest takes its exact new trust first. If it refuses, nothing else changed;
            // a retry repeats the whole request because the engine has not advanced.
            if let Some((_, after)) = &trust
                && let Err(error) = self.update_guest_trust(after)
            {
                state.guest_trust_uncertain = error.effect == ErrorEffect::Unknown;
                if error.effect == ErrorEffect::None {
                    let _ = state.retention.confirm(previous_source);
                }
                return Err(error);
            }

            // All-or-nothing: validate and bind replacement endpoints without starting
            // new listeners yet so traffic never sees new ports under the old policy.
            let prepared_ports = match (ports_handle, &mappings) {
                (Some(handle), Some(mappings)) => match handle.prepare(mappings) {
                    Ok(prepared_ports) => Some(prepared_ports),
                    Err(error) => {
                        let mut error = ControlError::rejected(
                            "ports_update_rejected",
                            format!("network settings were not changed: {error}"),
                        );
                        if let Some((before, _)) = &trust
                            && let Err(rollback) = self.update_guest_trust(before)
                        {
                            state.guest_trust_uncertain = true;
                            error.message = format!(
                                "{}; the guest trust could not be restored, so restart the sandbox to recover it: {}",
                                error.message, rollback.message
                            );
                            error.effect = ErrorEffect::Unknown;
                        }
                        if error.effect == ErrorEffect::None {
                            let _ = state.retention.confirm(previous_source);
                        }
                        return Err(error);
                    }
                },
                _ => None,
            };

            // No fallible work follows. Retiring listeners stop under the previous policy,
            // settings and policy publish together under one lock (so new rules never run
            // with stale `strict`, TLS, proxy, or NAT64 settings), and new listeners only
            // start once the new policy is active.
            let publish_settings_and_policy = || match (prepared, policy_handle, policy) {
                (Some(prepared), _, policy) => prepared.publish_with_policy(policy),
                (None, Some(handle), Some(policy)) => handle.replace(policy),
                (None, _, _) => {}
            };
            if let Some(prepared_ports) = prepared_ports {
                prepared_ports.apply_with(publish_settings_and_policy);
            } else {
                publish_settings_and_policy();
            }

            // Wait for the packet loop to snapshot the published enforcement generation
            // and finish revoking newly denied flows before confirming retention.
            let enforcement_wait = Duration::from_secs(5);
            let enforced = if let Some(handle) = settings_handle {
                handle.wait_for_enforcement(enforcement_wait)
            } else if let Some(handle) = policy_handle {
                handle.wait_for_enforcement(enforcement_wait)
            } else {
                true
            };

            if let Some(next_digest) = next_intercept_ca_sha256 {
                state.checkpoint.set_intercept_ca_sha256(next_digest);
            }
            state.revision = next_revision;
            if !enforced {
                // Settings/policy were already published, but the packet loop did not
                // confirm enforcement (stalled or exited). Keep the pending retention
                // fence and report an unknown effect.
                let mut err = ControlError::rejected(
                    "network_enforcement_unknown",
                    "network changes were published, but the packet loop did not confirm enforcement in time; outcome uncertain",
                );
                err.effect = ErrorEffect::Unknown;
                return Err(err);
            }
            if let Err(error) = state.retention.confirm(next_source) {
                // The revision already advanced because the network changes are live.
                // Preserve the pending fence and report unknown effect.
                let mut err = ControlError::rejected(
                    "configuration_outcome_unknown",
                    format!(
                        "network changes are live but configuration confirmation failed; \
                         outcome uncertain; the runtime remains running: {error}"
                    ),
                );
                err.effect = ErrorEffect::Unknown;
                return Err(err);
            }

            Ok(result)
        }

        #[cfg(not(feature = "net"))]
        {
            let _ = (&mut state, request, reply_limit);
            Err(ControlError::rejected(
                "unsupported_feature",
                "runtime was built without networking",
            ))
        }
    }

    /// Replace the guest's microsandbox-managed trust roots and wait for its acknowledgement.
    ///
    /// The raw bundles under `/.msb/tls` change first and are restored if the guest rejects
    /// the update. A lost or late reply, or a failed restore, leaves the effect unknown.
    #[cfg(feature = "net")]
    fn update_guest_trust(&self, trust: &GuestTrust) -> Result<(), ControlError> {
        let previous = GuestTrustFiles::read(&self.guest_tls_dir).map_err(|error| {
            ControlError::rejected(
                "guest_trust_failed",
                format!("could not read the guest trust files: {error}"),
            )
        })?;
        let next = GuestTrustFiles {
            ca: trust.interception_ca.clone().map(String::into_bytes),
            host_cas: trust.host_cas.clone().map(String::into_bytes),
        };

        if let Err(error) = next.write(&self.guest_tls_dir) {
            let mut error = ControlError::rejected(
                "guest_trust_failed",
                format!("could not write the guest trust files: {error}"),
            );
            if previous.write(&self.guest_tls_dir).is_err() {
                error.effect = ErrorEffect::Unknown;
            }
            return Err(error);
        }

        let result = self.send_guest_trust(trust);
        if let Err(error) = &result
            && error.effect == ErrorEffect::None
            && let Err(restore) = previous.write(&self.guest_tls_dir)
        {
            return Err(ControlError {
                code: error.code.clone(),
                message: format!(
                    "{}; the guest trust files could not be restored: {restore}",
                    error.message
                ),
                effect: ErrorEffect::Unknown,
            });
        }

        result
    }

    /// Ask the guest agent to replace its OS trust roots.
    #[cfg(feature = "net")]
    fn send_guest_trust(&self, trust: &GuestTrust) -> Result<(), ControlError> {
        let unknown = |message: String| ControlError {
            code: "guest_trust_failed".into(),
            message,
            effect: ErrorEffect::Unknown,
        };

        let request = Message::with_payload(
            MessageType::TlsTrustUpdate,
            WORKLOAD_CONTROL_ID,
            &TlsTrustUpdate {
                interception_ca: trust.interception_ca.clone(),
                host_cas: trust.host_cas.clone(),
            },
        )
        .map_err(|error| {
            ControlError::rejected("guest_trust_failed", format!("guest trust update: {error}"))
        })?;

        let workload = Arc::clone(&self.signal_workload);
        let reply = self
            .signal_runtime
            .block_on(async move {
                tokio::time::timeout(
                    GUEST_TRUST_TIMEOUT,
                    workload.request(request, TLS_TRUST_ATTEMPT),
                )
                .await
            })
            .map_err(|_| unknown("the guest did not confirm its trust update in time".into()))?
            .map_err(|error| unknown(format!("guest trust update: {error}")))?;

        match reply.t {
            MessageType::TlsTrustUpdated => Ok(()),
            MessageType::CoreError => {
                let reply: TlsTrustError = reply
                    .payload()
                    .map_err(|_| unknown("the guest returned an unreadable trust error".into()))?;
                let message = format!(
                    "the guest could not update its trusted certificates: {}",
                    reply.error.message
                );
                if reply.rollback_failed {
                    return Err(unknown(message));
                }
                Err(ControlError::rejected("guest_trust_failed", message))
            }
            _ => Err(unknown(
                "the guest returned an unexpected trust reply".into(),
            )),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "net")]
fn retained_source_after_network_modify(
    mut source: Value,
    modification: &NetworkModification,
    result: &NetworkModifyResult,
) -> Option<Value> {
    let network_slot = source.get_mut("network")?;
    let mut network: NetworkSpec = serde_json::from_value(network_slot.clone()).ok()?;

    if let Some(policy) = &result.policy {
        network.policy = Some(policy.clone());
    }
    if let Some(ports) = &result.ports {
        network.ports = ports.clone();
    }
    if result.settings {
        modification.apply_settings(&mut network).ok()?;
    }

    *network_slot = serde_json::to_value(network).ok()?;
    Some(source)
}

/// Reject edits the runtime cannot apply in place, before preparing anything.
///
/// Policy and ports must arrive resolved, as complete replacements. NIC and device settings
/// need a restart; the caller's planner reports them that way. Guest trust changes are
/// checked against the guest agent once the prepared settings show what the guest must trust.
#[cfg(feature = "net")]
fn check_live_network_modification(modification: &NetworkModification) -> Result<(), ControlError> {
    if modification.rules_replace.is_some()
        || !modification.rules_add.is_empty()
        || !modification.rules_prepend.is_empty()
        || !modification.rules_remove.is_empty()
        || modification.default_egress.is_some()
        || modification.default_ingress.is_some()
        || modification.ports_add.is_some()
        || modification.ports_remove.is_some()
    {
        return Err(ControlError::rejected(
            "invalid_modification",
            "live network edits must carry the complete policy and port list",
        ));
    }

    let restart_only = [
        ("enabled", modification.enabled.is_some()),
        (
            "interface",
            modification
                .interface
                .as_ref()
                .is_some_and(|interface| !interface.is_empty()),
        ),
        (
            "rate_limiter",
            modification
                .rate_limiter
                .as_ref()
                .is_some_and(|limits| limits.as_ref().is_none_or(|limits| !limits.is_empty())),
        ),
        (
            "tcp_accept_queue_size",
            modification.tcp_accept_queue_size.is_some(),
        ),
    ];
    if let Some((field, _)) = restart_only.iter().find(|(_, set)| *set) {
        return Err(ControlError::rejected(
            "unsupported_feature",
            format!("network.{field} cannot change while the sandbox is running"),
        ));
    }

    Ok(())
}

/// Convert and validate a complete tenant policy without installing it.
#[cfg(feature = "net")]
fn live_network_policy(policy: NetworkPolicy) -> Result<EngineNetworkPolicy, ControlError> {
    let value = serde_json::to_value(policy)
        .map_err(|_| ControlError::rejected("invalid_policy", "invalid network policy"))?;
    let policy: EngineNetworkPolicy = serde_json::from_value(value)
        .map_err(|_| ControlError::rejected("invalid_policy", "invalid network policy"))?;
    policy.validate().map_err(|error| {
        ControlError::rejected(
            "policy_update_rejected",
            format!("invalid network policy: {error}"),
        )
    })?;
    Ok(policy)
}

/// Convert the complete published-port list without binding anything.
#[cfg(feature = "net")]
fn live_port_mappings(ports: &[PublishedPortSpec]) -> Result<Vec<PublishedPort>, ControlError> {
    ports
        .iter()
        .map(|port| {
            Ok(PublishedPort {
                host_port: port.host_port,
                guest_port: port.guest_port,
                host_bind: port.host_bind.parse().map_err(|_| {
                    ControlError::rejected(
                        "invalid_ports",
                        "published port bind address is invalid",
                    )
                })?,
                protocol: match port.protocol {
                    PortProtocol::Tcp => EnginePortProtocol::Tcp,
                    PortProtocol::Udp => EnginePortProtocol::Udp,
                },
            })
        })
        .collect()
}

/// Pair the caller-resolved password with the username named by the new proxy.
#[cfg(feature = "net")]
fn proxy_credentials(
    modification: &NetworkModification,
    password: Option<SecretValue>,
) -> Result<Option<ResolvedProxyCredentials>, ControlError> {
    let username = match &modification.outbound_proxy {
        Some(Some(OutboundProxy::HttpConnect {
            credentials: Some(credentials),
            ..
        })) => Some((true, credentials.username.as_str())),
        Some(Some(OutboundProxy::Socks5 {
            credentials: Some(credentials),
            ..
        })) => Some((false, credentials.username.as_str())),
        _ => None,
    };

    match (username, password) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(ControlError::rejected(
            "invalid_modification",
            "the outbound proxy credentials need a resolved password",
        )),
        (None, Some(_)) => Err(ControlError::rejected(
            "invalid_modification",
            "a proxy password requires outbound proxy credentials",
        )),
        (Some((true, username)), Some(password)) => {
            Ok(Some(ResolvedProxyCredentials::HttpConnect(
                ResolvedHttpConnectCredentials::new(username, password.0.as_str()),
            )))
        }
        (Some((false, username)), Some(password)) => Ok(Some(ResolvedProxyCredentials::Socks5(
            ResolvedSocks5Credentials::new(username, password.0.as_str()),
        ))),
    }
}

#[cfg(feature = "net")]
fn validate_network_modify_reply(
    result: &NetworkModifyResult,
    reply_limit: u32,
) -> Result<(), ControlError> {
    let limit = reply_limit.min(NETWORK_MODIFY_REPLY_BYTES) as usize;
    let too_large = || {
        ControlError::rejected(
            "network_too_large",
            format!("network modification exceeds the {limit}-byte control reply limit"),
        )
    };

    let frame = Envelope::new(3, "control.network.modify.result", result)
        .and_then(|envelope| envelope.frame(0, 1))
        .map_err(|_| too_large())?;
    let mut encoded = Vec::new();
    codec::encode_raw_to_buf(&frame, &mut encoded).map_err(|_| too_large())?;
    if encoded.len() > limit {
        return Err(too_large());
    }

    Ok(())
}

#[cfg(all(feature = "net", unix))]
fn open_guest_tls_dir(dir: &Path, create: bool) -> io::Result<Option<File>> {
    let parent = dir.parent().ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidInput,
            "guest trust directory has no parent",
        )
    })?;
    let name = dir.file_name().ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidInput,
            "guest trust directory has no file name",
        )
    })?;
    let name_c = CString::new(name.as_bytes()).map_err(|_| {
        Error::new(
            ErrorKind::InvalidInput,
            "guest trust directory name contains a NUL byte",
        )
    })?;

    if create {
        fs::create_dir_all(parent)?;
    }

    let parent_dir = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
    {
        Ok(file) => file,
        Err(error) if !create && error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };

    if create {
        // SAFETY: `parent_dir` is a valid directory fd and `name_c` is NUL-terminated.
        let rc = unsafe { libc::mkdirat(parent_dir.as_raw_fd(), name_c.as_ptr(), 0o755) };
        if rc < 0 {
            let error = Error::last_os_error();
            if error.kind() != ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
    }

    // SAFETY: `parent_dir` is a valid directory fd and `name_c` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent_dir.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = Error::last_os_error();
        if !create && error.kind() == ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error);
    }

    // SAFETY: `openat` returned a fresh owned file descriptor.
    Ok(Some(unsafe { File::from_raw_fd(fd) }))
}

#[cfg(all(feature = "net", unix))]
fn read_guest_trust_file(dir: &File, name: &str) -> io::Result<Option<Vec<u8>>> {
    let name_c = CString::new(name).map_err(|_| {
        Error::new(
            ErrorKind::InvalidInput,
            "guest trust filename contains a NUL byte",
        )
    })?;

    // SAFETY: `dir` is a pinned directory fd and `name_c` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = Error::last_os_error();
        if error.kind() == ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error);
    }

    // SAFETY: `openat` returned a fresh owned file descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    if !file.metadata()?.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("guest trust entry {name:?} is not a regular file"),
        ));
    }

    let mut bytes = Vec::new();
    file.take((MAX_GUEST_TRUST_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_GUEST_TRUST_FILE_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("guest trust file {name:?} exceeds {MAX_GUEST_TRUST_FILE_BYTES} bytes"),
        ));
    }

    Ok(Some(bytes))
}

#[cfg(all(feature = "net", unix))]
fn write_guest_trust_file(dir: &File, name: &str, contents: &[u8]) -> io::Result<()> {
    let target_c = CString::new(name).map_err(|_| {
        Error::new(
            ErrorKind::InvalidInput,
            "guest trust filename contains a NUL byte",
        )
    })?;

    for _ in 0..8 {
        let mut nonce = [0u8; 8];
        rand::rng().fill_bytes(&mut nonce);
        let staged_name = format!(".{name}.{}.tmp", hex::encode(nonce));
        let staged_c = CString::new(staged_name).expect("hex temp name has no NUL bytes");

        // SAFETY: `dir` is a pinned directory fd, `staged_c` is NUL-terminated, and
        // `O_CREAT | O_EXCL | O_NOFOLLOW` never follows links or opens an existing entry.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                staged_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644 as libc::c_uint,
            )
        };
        if fd < 0 {
            let error = Error::last_os_error();
            if error.kind() == ErrorKind::AlreadyExists {
                continue;
            }
            return Err(error);
        }

        // SAFETY: `openat` returned a fresh owned file descriptor.
        let mut file = unsafe { File::from_raw_fd(fd) };
        if let Err(error) = file.write_all(contents) {
            drop(file);
            // SAFETY: `dir` is valid and `staged_c` is NUL-terminated.
            unsafe {
                libc::unlinkat(dir.as_raw_fd(), staged_c.as_ptr(), 0);
            }
            return Err(error);
        }
        drop(file);

        // SAFETY: `dir` is valid and both names are NUL-terminated; `renameat` replaces
        // the destination directory entry atomically without following symlinks.
        let rc = unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                staged_c.as_ptr(),
                dir.as_raw_fd(),
                target_c.as_ptr(),
            )
        };
        if rc < 0 {
            let error = Error::last_os_error();
            // SAFETY: `dir` is valid and `staged_c` is NUL-terminated.
            unsafe {
                libc::unlinkat(dir.as_raw_fd(), staged_c.as_ptr(), 0);
            }
            return Err(error);
        }

        return Ok(());
    }

    Err(Error::new(
        ErrorKind::AlreadyExists,
        "could not allocate a fresh guest trust staging file",
    ))
}

#[cfg(all(feature = "net", unix))]
fn remove_guest_trust_file(dir: &File, name: &str) -> io::Result<()> {
    let name_c = CString::new(name).map_err(|_| {
        Error::new(
            ErrorKind::InvalidInput,
            "guest trust filename contains a NUL byte",
        )
    })?;

    // SAFETY: `dir` is a pinned directory fd and `name_c` is NUL-terminated.
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), name_c.as_ptr(), 0) };
    if rc < 0 {
        let error = Error::last_os_error();
        if error.kind() != ErrorKind::NotFound {
            return Err(error);
        }
    }

    Ok(())
}

#[cfg(all(feature = "net", not(unix)))]
fn open_guest_tls_dir(dir: &Path, create: bool) -> io::Result<Option<PathBuf>> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(Error::new(
            ErrorKind::InvalidData,
            "guest trust path is not a real directory",
        )),
        Ok(_) => Ok(Some(dir.to_path_buf())),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            fs::create_dir_all(dir)?;
            Ok(Some(dir.to_path_buf()))
        }
        Err(error) => Err(error),
    }
}

#[cfg(all(feature = "net", not(unix)))]
fn read_guest_trust_file(dir: &Path, name: &str) -> io::Result<Option<Vec<u8>>> {
    let path = dir.join(name);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("guest trust entry {name:?} is not a regular file"),
        ));
    }

    let file = File::open(&path)?;
    let mut bytes = Vec::new();
    file.take((MAX_GUEST_TRUST_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_GUEST_TRUST_FILE_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("guest trust file {name:?} exceeds {MAX_GUEST_TRUST_FILE_BYTES} bytes"),
        ));
    }

    Ok(Some(bytes))
}

#[cfg(all(feature = "net", not(unix)))]
fn write_guest_trust_file(dir: &Path, name: &str, contents: &[u8]) -> io::Result<()> {
    let target = dir.join(name);

    for _ in 0..8 {
        let mut nonce = [0u8; 8];
        rand::rng().fill_bytes(&mut nonce);
        let staged = dir.join(format!(".{name}.{}.tmp", hex::encode(nonce)));

        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
        {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        if let Err(error) = file.write_all(contents) {
            drop(file);
            let _ = fs::remove_file(&staged);
            return Err(error);
        }
        drop(file);

        if let Err(error) = fs::rename(&staged, &target) {
            let _ = fs::remove_file(&staged);
            return Err(error);
        }

        return Ok(());
    }

    Err(Error::new(
        ErrorKind::AlreadyExists,
        "could not allocate a fresh guest trust staging file",
    ))
}

#[cfg(all(feature = "net", not(unix)))]
fn remove_guest_trust_file(dir: &Path, name: &str) -> io::Result<()> {
    match fs::remove_file(dir.join(name)) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, feature = "net"))]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    #[cfg(unix)]
    use std::sync::atomic::AtomicBool;
    #[cfg(unix)]
    use std::time::Duration;

    #[cfg(unix)]
    use microsandbox_db::DbWriteConnection;
    #[cfg(unix)]
    use microsandbox_network::policy::{Action as EngineAction, NetworkPolicy as EnginePolicy};
    #[cfg(unix)]
    use microsandbox_protocol::bootstrap::GuestBootstrap;
    #[cfg(unix)]
    use microsandbox_protocol::control::NETWORK_MODIFY_REPLY_BYTES;
    use microsandbox_protocol::control::{ErrorEffect, SecretValue};
    use microsandbox_types::modify::NetworkModification;
    use microsandbox_types::{NetworkPolicy, NetworkSpec, PortProtocol, PublishedPortSpec};
    #[cfg(unix)]
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    use serde_json::{Value, json};
    #[cfg(unix)]
    use tokio::runtime::Handle;

    use super::*;
    #[cfg(unix)]
    use crate::checkpoint::layout::guest_root;
    #[cfg(unix)]
    use crate::metrics::ConfirmedMemoryLimit;
    #[cfg(unix)]
    use crate::retention::{RetentionJournal, RetentionOwner};
    #[cfg(unix)]
    use crate::runner::control::executor::new_runtime_boot_id;
    #[cfg(unix)]
    use crate::runner::relay::RelayIdleState;
    #[cfg(unix)]
    use crate::runner::workload_control::WorkloadControl;
    #[cfg(unix)]
    use crate::vm::VmConfig;

    #[test]
    fn live_network_edits_must_be_resolved_and_restart_free() {
        let edit = |value: Value| -> NetworkModification { serde_json::from_value(value).unwrap() };
        let rule = json!({
            "direction": "egress", "destination": "any", "action": "allow"
        });

        for value in [
            json!({"rules_add": [rule]}),
            json!({"rules_replace": []}),
            json!({"default_egress": "allow"}),
            json!({"ports_add": []}),
            json!({"ports_remove": []}),
        ] {
            assert_eq!(
                check_live_network_modification(&edit(value))
                    .unwrap_err()
                    .code,
                "invalid_modification"
            );
        }

        for value in [
            json!({"enabled": true}),
            json!({"interface": {"mtu": 1400}}),
            json!({"rate_limiter": null}),
            json!({"tcp_accept_queue_size": 128}),
            json!({"tcp_accept_queue_size": null}),
        ] {
            let error = check_live_network_modification(&edit(value)).unwrap_err();
            assert_eq!(error.code, "unsupported_feature");
            assert_eq!(error.effect, ErrorEffect::None);
        }

        for value in [
            json!({}),
            json!({"replace": {"rules": []}, "ports_replace": []}),
            json!({"dns": {"query_timeout_ms": 500}, "strict": true}),
            json!({"tls": {"enabled": true}, "trust_host_cas": true}),
            json!({"interface": {}, "rate_limiter": {}}),
        ] {
            check_live_network_modification(&edit(value)).unwrap();
        }
    }

    #[test]
    fn proxy_passwords_pair_with_the_requested_credentials() {
        let edit = |proxy: Value| -> NetworkModification {
            serde_json::from_value(json!({ "outbound_proxy": proxy })).unwrap()
        };
        let password = || Some(SecretValue("sentinel-proxy-password".into()));
        let authenticated = edit(json!({
            "protocol": "socks5", "address": "127.0.0.1:1080",
            "credentials": {"username": "sandbox", "password": {"kind": "env", "var": "PROXY"}}
        }));
        let anonymous = edit(json!({
            "protocol": "socks5", "address": "127.0.0.1:1080"
        }));

        assert!(
            proxy_credentials(&authenticated, password())
                .unwrap()
                .is_some()
        );
        assert!(proxy_credentials(&anonymous, None).unwrap().is_none());
        assert!(
            proxy_credentials(&edit(Value::Null), None)
                .unwrap()
                .is_none()
        );

        for (modification, password) in [
            (&authenticated, None),
            (&anonymous, password()),
            (&NetworkModification::default(), password()),
        ] {
            assert_eq!(
                proxy_credentials(modification, password).unwrap_err().code,
                "invalid_modification"
            );
        }
    }

    #[test]
    fn guest_trust_files_replace_and_remove_bundles() {
        let directory = tempfile::tempdir().unwrap();
        let tls = directory.path().join(GUEST_TLS_DIR);

        let empty = GuestTrustFiles::read(&tls).unwrap();
        assert!(empty.ca.is_none() && empty.host_cas.is_none());

        GuestTrustFiles {
            ca: Some(b"interception".to_vec()),
            host_cas: Some(b"host".to_vec()),
        }
        .write(&tls)
        .unwrap();
        let written = GuestTrustFiles::read(&tls).unwrap();
        assert_eq!(written.ca.as_deref(), Some(&b"interception"[..]));
        assert_eq!(written.host_cas.as_deref(), Some(&b"host"[..]));

        // Removal is idempotent and leaves no staging files behind.
        for _ in 0..2 {
            GuestTrustFiles {
                ca: None,
                host_cas: Some(b"rotated".to_vec()),
            }
            .write(&tls)
            .unwrap();
        }
        let rotated = GuestTrustFiles::read(&tls).unwrap();
        assert!(rotated.ca.is_none());
        assert_eq!(rotated.host_cas.as_deref(), Some(&b"rotated"[..]));
        assert_eq!(fs::read_dir(&tls).unwrap().count(), 1);
    }

    #[test]
    fn retained_network_modify_updates_policy_ports_and_settings() {
        let initial_network: NetworkSpec = serde_json::from_value(json!({
            "enabled": true,
            "interface": {"mtu": 1400},
            "secrets": {
                "secrets": [{
                    "env_var": "API_KEY",
                    "allowed_hosts": [{"exact": "api.example.com"}],
                    "placeholder": "$MSB_SECRET_API_KEY",
                    "source": {"kind": "env", "var": "HOST_API_KEY"}
                }],
                "violation_action": "block"
            }
        }))
        .unwrap();
        let source = json!({
            "resources": {"cpus": 2, "memory_mib": 512},
            "image": {"Oci": {"reference": "alpine"}},
            "network": serde_json::to_value(&initial_network).unwrap(),
        });

        let modification: NetworkModification = serde_json::from_value(json!({
            "dns": {"query_timeout_ms": 2500, "nameservers": ["1.1.1.1:53"]},
            "http": {"deny_response": true, "deny_message": "blocked"},
            "strict": true,
            "max_tcp_connections": 64,
            "max_inbound_tcp_connections": 16,
            "max_udp_connections": 32,
            "trust_host_cas": true,
            "outbound_proxy": {
                "protocol": "socks5",
                "address": "127.0.0.1:1080",
                "credentials": {
                    "username": "sandbox",
                    "password": {"kind": "env", "var": "PROXY_PASS"}
                }
            },
            "secret_violation_action": "block-and-log"
        }))
        .unwrap();
        let policy: NetworkPolicy = serde_json::from_value(json!({
            "rules": [{"direction": "egress", "destination": {"domain": "example.com"}, "action": "allow"}],
            "default_egress": "deny",
            "default_ingress": "deny"
        }))
        .unwrap();
        let ports = vec![PublishedPortSpec {
            host_bind: "127.0.0.1".into(),
            host_port: 8080,
            guest_port: 80,
            protocol: PortProtocol::Tcp,
        }];
        let result = NetworkModifyResult {
            policy: Some(policy.clone()),
            ports: Some(ports.clone()),
            settings: true,
        };

        let updated = retained_source_after_network_modify(source, &modification, &result).unwrap();
        assert_eq!(updated["resources"]["cpus"], 2);
        assert_eq!(updated["image"]["Oci"]["reference"], "alpine");

        let mut expected_network = initial_network;
        expected_network.policy = Some(policy);
        expected_network.ports = ports;
        modification.apply_settings(&mut expected_network).unwrap();
        assert_eq!(
            updated["network"],
            serde_json::to_value(&expected_network).unwrap()
        );

        // Secret entries and restart-only interface overrides stay intact.
        assert_eq!(updated["network"]["interface"]["mtu"], 1400);
        assert_eq!(
            updated["network"]["secrets"]["secrets"][0]["env_var"],
            "API_KEY"
        );
        assert_eq!(
            updated["network"]["secrets"]["violation_action"],
            "block-and-log"
        );

        // Missing or malformed network section returns None rather than keeping stale data.
        assert!(retained_source_after_network_modify(json!({}), &modification, &result).is_none());
        assert!(
            retained_source_after_network_modify(
                json!({"network": "invalid"}),
                &modification,
                &result,
            )
            .is_none()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn modify_network_fences_and_confirms_retention_journal() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().unwrap();
        let vm = msb_krun::VmBuilder::new().build().unwrap();
        let config = VmConfig {
            libkrunfw_path: Default::default(),
            thp: Default::default(),
            nested_virt: Default::default(),
            guest_clock: Default::default(),
            memory_cache_dir: None,
            vcpus: 1,
            memory_mib: 256,
            max_cpus: 1,
            max_memory_mib: 256,
            cpu_placement: Default::default(),
            placement_profile_name: None,
            placement_profile: None,
            fs_state_limit_bytes: None,
            block_writeback_limit_bytes: None,
            rootfs_path: None,
            rootfs_follow_root_symlinks: false,
            rootfs_disk: None,
            rootfs_disk_format: None,
            rootfs_disk_readonly: false,
            rootfs_disk_spec: None,
            rootfs_disk_runtime_owned: false,
            rootfs_vmdk: None,
            rootfs_upper: None,
            rootfs_upper_spec: None,
            mounts: Vec::new(),
            file_mounts: Vec::new(),
            owned_volumes: Vec::new(),
            disks: Vec::new(),
            vsock: Vec::new(),
            backends: Vec::new(),
            init_path: None,
            bootstrap: Default::default(),
            exec_path: None,
            exec_args: Vec::new(),
            network: Default::default(),
            deployment_profile: Default::default(),
            multi_tenant: Default::default(),
            sandbox_slot: 1,
            checkpoint_restore: None,
        };
        let catalog_path = root.path().join("catalog.db");
        let db = DbWriteConnection::open(
            &catalog_path,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let initial_network = NetworkSpec {
            enabled: true,
            ..Default::default()
        };
        let initial_source = json!({
            "network": serde_json::to_value(&initial_network).unwrap()
        });
        let initial_source_json = serde_json::to_string(&initial_source).unwrap();

        db.execute_unprepared(
            "CREATE TABLE sandbox (id INTEGER PRIMARY KEY, created_at TEXT, status TEXT, config TEXT, active_config TEXT); \
             CREATE TABLE run (id INTEGER PRIMARY KEY, sandbox_id INTEGER, started_at TEXT, status TEXT, terminated_at TEXT, pid INTEGER);",
        )
        .await
        .unwrap();
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO sandbox VALUES (1, 'created', 'Running', ?, ?)",
            [
                initial_source_json.clone().into(),
                initial_source_json.into(),
            ],
        ))
        .await
        .unwrap();
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO run VALUES (1, 1, 'started', 'Running', NULL, ?)",
            [(std::process::id() as i64).into()],
        ))
        .await
        .unwrap();

        let owner = RetentionOwner::for_run(&db, &catalog_path, 1, 1, new_runtime_boot_id())
            .await
            .unwrap();
        let retention = RetentionJournal::begin_start(root.path(), owner.clone()).unwrap();
        let policy_handle = NetworkPolicyHandle::new(EnginePolicy {
            rules: Vec::new(),
            default_egress: EngineAction::Deny,
            default_ingress: EngineAction::Deny,
        });
        let executor = RuntimeControlExecutor::new(
            vm.control_handle(),
            None,
            &root.path().join("run"),
            &config,
            &GuestBootstrap::default(),
            Handle::current(),
            &root.path().join("agent.sock"),
            Arc::new(RelayIdleState::default()),
            WorkloadControl::new(),
            Arc::new(AtomicBool::new(false)),
            None,
            Default::default(),
            ConfirmedMemoryLimit::boot(256 << 20, vm.metrics_handle()),
            None,
            Default::default(),
            retention,
            db,
        )
        .unwrap()
        .with_network_policy(Some(policy_handle));

        // Guest-visible TLS bundles live under the shared guest root, not runtime_dir directly.
        assert_eq!(
            executor.guest_tls_dir,
            guest_root(&root.path().join("run"))
                .unwrap()
                .join(GUEST_TLS_DIR)
        );

        let allow_example: NetworkModification = serde_json::from_value(json!({
            "replace": {
                "rules": [{"direction": "egress", "destination": {"domain": "example.com"}, "action": "allow"}],
                "default_egress": "deny",
                "default_ingress": "deny"
            }
        }))
        .unwrap();

        // Activation has not confirmed yet: modify_network must be refused before mutation.
        let reply_limit = NETWORK_MODIFY_REPLY_BYTES;
        let busy = executor
            .modify_network(
                NetworkModify {
                    modification: allow_example.clone(),
                    outbound_proxy_password: None,
                },
                reply_limit,
            )
            .unwrap_err();
        assert_eq!(busy.code, "runtime_busy");
        assert_eq!(
            RetentionJournal::read(root.path())
                .unwrap()
                .unwrap()
                .generation,
            1
        );

        // Confirm start with an initial active network configuration.
        executor
            .state
            .lock()
            .unwrap()
            .retention
            .confirm(Some(initial_source))
            .unwrap();

        // A negotiated reply limit smaller than the normalized reply rejects before mutating.
        let oversized = executor
            .modify_network(
                NetworkModify {
                    modification: allow_example.clone(),
                    outbound_proxy_password: None,
                },
                64,
            )
            .unwrap_err();
        assert_eq!(oversized.code, "network_too_large");
        assert_eq!(
            RetentionJournal::read(root.path())
                .unwrap()
                .unwrap()
                .generation,
            1
        );

        // No-op and pre-mutation validation errors must not dirty the retention journal.
        executor
            .modify_network(
                NetworkModify {
                    modification: NetworkModification::default(),
                    outbound_proxy_password: None,
                },
                reply_limit,
            )
            .unwrap();
        let rejected = executor
            .modify_network(
                NetworkModify {
                    modification: serde_json::from_value(json!({"enabled": false})).unwrap(),
                    outbound_proxy_password: None,
                },
                reply_limit,
            )
            .unwrap_err();
        assert_eq!(rejected.code, "unsupported_feature");

        let after_noop = RetentionJournal::read(root.path()).unwrap().unwrap();
        assert_eq!(after_noop.generation, 1);
        assert!(after_noop.current(&owner).is_some());

        // Live policy modification advances retention generation and updates confirmed source.
        let applied = executor
            .modify_network(
                NetworkModify {
                    modification: allow_example,
                    outbound_proxy_password: None,
                },
                reply_limit,
            )
            .unwrap();
        let applied_policy = applied.policy.expect("normalized policy");

        let persisted = RetentionJournal::read(root.path()).unwrap().unwrap();
        assert_eq!(persisted.generation, 2);
        let confirmed = persisted.current(&owner).expect("confirmed live source");
        let source = confirmed.source.as_ref().expect("source value");
        assert_eq!(
            source["network"]["policy"],
            serde_json::to_value(&applied_policy).unwrap()
        );

        // Mirror the SDK's active_config update and confirm live capture selection agrees.
        let mut updated_active_network = initial_network;
        updated_active_network.policy = Some(applied_policy);
        let updated_active_json = serde_json::to_string(&json!({
            "network": serde_json::to_value(&updated_active_network).unwrap()
        }))
        .unwrap();
        executor
            .retention_db
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "UPDATE sandbox SET active_config = ? WHERE id = 1",
                [updated_active_json.into()],
            ))
            .await
            .unwrap();

        let executor = Arc::new(executor);
        let check_executor = Arc::clone(&executor);
        let selected = tokio::task::spawn_blocking(move || {
            let state = check_executor.state.lock().unwrap();
            check_executor
                .signal_runtime
                .block_on(
                    state
                        .retention
                        .select_live_configuration(&check_executor.retention_db),
                )
                .unwrap()
                .map(|selected| selected.configuration().generation)
        })
        .await
        .unwrap();
        assert_eq!(selected, Some(2));

        // Unknown prior provenance stays unknown after a later live network modification.
        {
            let mut state = executor.state.lock().unwrap();
            state.retention.begin_modify().unwrap();
            state.retention.confirm(None).unwrap();
        }
        let allow_other: NetworkModification = serde_json::from_value(json!({
            "replace": {
                "rules": [{"direction": "egress", "destination": {"domain": "other.example"}, "action": "allow"}],
                "default_egress": "deny",
                "default_ingress": "deny"
            }
        }))
        .unwrap();
        executor
            .modify_network(
                NetworkModify {
                    modification: allow_other,
                    outbound_proxy_password: None,
                },
                reply_limit,
            )
            .unwrap();

        let after_unknown = RetentionJournal::read(root.path()).unwrap().unwrap();
        assert_eq!(after_unknown.generation, 4);
        assert!(after_unknown.pending.is_none());
        assert!(
            after_unknown
                .confirmed
                .as_ref()
                .expect("confirmed record")
                .source
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn guest_trust_files_reject_symlinks_and_oversized_reads() {
        let dir = tempfile::tempdir().unwrap();
        let host_victim = dir.path().join("host-secret.txt");
        fs::write(&host_victim, b"untouched").unwrap();

        let guest_root = dir.path().join("guest-state");
        let tls_dir = guest_root.join(GUEST_TLS_DIR);
        fs::create_dir_all(&tls_dir).unwrap();

        // A guest-planted symlink at the static staging name must never be followed.
        symlink(&host_victim, tls_dir.join(".ca.pem.staged")).unwrap();
        GuestTrustFiles {
            ca: Some(b"new-ca".to_vec()),
            host_cas: None,
        }
        .write(&tls_dir)
        .unwrap();
        assert_eq!(fs::read(&host_victim).unwrap(), b"untouched");
        assert_eq!(
            fs::read(tls_dir.join(GUEST_TLS_CA_FILE)).unwrap(),
            b"new-ca"
        );

        // A guest-planted symlink at ca.pem must be rejected on read and replaced (not followed) on write.
        fs::remove_file(tls_dir.join(GUEST_TLS_CA_FILE)).unwrap();
        symlink(&host_victim, tls_dir.join(GUEST_TLS_CA_FILE)).unwrap();
        assert!(GuestTrustFiles::read(&tls_dir).is_err());
        GuestTrustFiles {
            ca: Some(b"replaced-ca".to_vec()),
            host_cas: None,
        }
        .write(&tls_dir)
        .unwrap();
        assert_eq!(fs::read(&host_victim).unwrap(), b"untouched");
        assert_eq!(
            fs::read(tls_dir.join(GUEST_TLS_CA_FILE)).unwrap(),
            b"replaced-ca"
        );

        // An oversized guest file must be rejected without unbounded allocation.
        fs::write(
            tls_dir.join(GUEST_TLS_CA_FILE),
            vec![b'x'; MAX_GUEST_TRUST_FILE_BYTES + 1],
        )
        .unwrap();
        assert!(GuestTrustFiles::read(&tls_dir).is_err());

        // Replacing the tls directory itself with a symlink must be rejected on both read and write.
        fs::remove_dir_all(&tls_dir).unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, &tls_dir).unwrap();
        assert!(GuestTrustFiles::read(&tls_dir).is_err());
        assert!(
            GuestTrustFiles {
                ca: Some(b"nope".to_vec()),
                host_cas: None,
            }
            .write(&tls_dir)
            .is_err()
        );
        assert!(!outside.join(GUEST_TLS_CA_FILE).exists());
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn modify_network_updates_checkpoint_ca_fingerprint_and_fences_uncertain_trust() {
        use crate::control::{CheckpointCaptureIntent, ControlRequest};
        use microsandbox_network::config::{
            MultiTenantConfig, NetworkConfig, ResolvedNetworkConfig,
        };
        use microsandbox_network::identity::generate_dedicated_ca;
        use microsandbox_network::network::SmoltcpNetwork;
        use microsandbox_protocol::core::{Pong, Ready, WORKLOAD_TRANSPORT_BARRIER_VERSION};
        use microsandbox_types::DeploymentProfile;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().unwrap();
        let vm = msb_krun::VmBuilder::new().build().unwrap();
        let config = VmConfig {
            libkrunfw_path: Default::default(),
            thp: Default::default(),
            nested_virt: Default::default(),
            guest_clock: Default::default(),
            memory_cache_dir: None,
            vcpus: 1,
            memory_mib: 256,
            max_cpus: 1,
            max_memory_mib: 256,
            cpu_placement: Default::default(),
            placement_profile_name: None,
            placement_profile: None,
            fs_state_limit_bytes: None,
            block_writeback_limit_bytes: None,
            rootfs_path: None,
            rootfs_follow_root_symlinks: false,
            rootfs_disk: None,
            rootfs_disk_format: None,
            rootfs_disk_readonly: false,
            rootfs_disk_spec: None,
            rootfs_disk_runtime_owned: false,
            rootfs_vmdk: None,
            rootfs_upper: None,
            rootfs_upper_spec: None,
            mounts: Vec::new(),
            file_mounts: Vec::new(),
            owned_volumes: Vec::new(),
            disks: Vec::new(),
            vsock: Vec::new(),
            backends: Vec::new(),
            init_path: None,
            bootstrap: Default::default(),
            exec_path: None,
            exec_args: Vec::new(),
            network: Default::default(),
            deployment_profile: Default::default(),
            multi_tenant: Default::default(),
            sandbox_slot: 1,
            checkpoint_restore: None,
        };

        let catalog_path = root.path().join("catalog.db");
        let db = DbWriteConnection::open(
            &catalog_path,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let initial_network = NetworkSpec {
            enabled: true,
            ..Default::default()
        };
        let initial_source = json!({
            "network": serde_json::to_value(&initial_network).unwrap()
        });
        let initial_source_json = serde_json::to_string(&initial_source).unwrap();
        db.execute_unprepared(
            "CREATE TABLE sandbox (id INTEGER PRIMARY KEY, created_at TEXT, status TEXT, config TEXT, active_config TEXT); \
             CREATE TABLE run (id INTEGER PRIMARY KEY, sandbox_id INTEGER, started_at TEXT, status TEXT, terminated_at TEXT, pid INTEGER);",
        )
        .await
        .unwrap();
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO sandbox VALUES (1, 'created', 'Running', ?, ?)",
            [
                initial_source_json.clone().into(),
                initial_source_json.into(),
            ],
        ))
        .await
        .unwrap();
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "INSERT INTO run VALUES (1, 1, 'started', 'Running', NULL, ?)",
            [(std::process::id() as i64).into()],
        ))
        .await
        .unwrap();

        let owner = RetentionOwner::for_run(&db, &catalog_path, 1, 1, new_runtime_boot_id())
            .await
            .unwrap();
        let retention = RetentionJournal::begin_start(root.path(), owner).unwrap();
        let network = SmoltcpNetwork::new(
            ResolvedNetworkConfig::new(NetworkConfig::default(), None),
            1,
            DeploymentProfile::SingleTenant,
            &MultiTenantConfig::default(),
        )
        .unwrap();

        let workload = WorkloadControl::new();
        workload.install_ready(
            MessageType::TlsTrustUpdate.min_protocol_version(),
            Ready {
                workload_transport_barrier_version: Some(WORKLOAD_TRANSPORT_BARRIER_VERSION),
                ..Ready::default()
            },
            false,
        );
        let mut guest_writes = workload.start();
        let responder_workload = Arc::clone(&workload);
        let responder = tokio::spawn(async move {
            while guest_writes.recv().await.is_some() {
                let _ = responder_workload.reply(
                    Message::with_payload(
                        MessageType::TlsTrustUpdated,
                        WORKLOAD_CONTROL_ID,
                        &Pong {},
                    )
                    .unwrap(),
                );
            }
        });

        let executor = Arc::new(
            RuntimeControlExecutor::new(
                vm.control_handle(),
                None,
                &root.path().join("run"),
                &config,
                &GuestBootstrap {
                    network: Some(microsandbox_protocol::bootstrap::BootstrapNetwork {
                        interface: "eth0".into(),
                        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                        mtu: 1500,
                        ipv4: None,
                        ipv6: None,
                    }),
                    ..Default::default()
                },
                Handle::current(),
                &root.path().join("agent.sock"),
                Arc::new(RelayIdleState::default()),
                Arc::clone(&workload),
                Arc::new(AtomicBool::new(false)),
                None,
                Default::default(),
                ConfirmedMemoryLimit::boot(256 << 20, vm.metrics_handle()),
                None,
                Default::default(),
                retention,
                db,
            )
            .unwrap()
            .with_network_policy(Some(network.network_policy_handle()))
            .with_network_ports(Some(network.port_publisher_handle()))
            .with_network_settings(Some(network.settings_handle())),
        );
        executor
            .state
            .lock()
            .unwrap()
            .retention
            .confirm(Some(initial_source))
            .unwrap();

        let control_ctx = crate::runner::control::ControlContext {
            executor: Arc::clone(&executor),
        };
        let gen2_env = crate::runner::control::handler::Handler::handle(
            &control_ctx,
            microsandbox_protocol::control::ControlOperation::GenerationOne(
                microsandbox_protocol::control::ControlRequest::Capabilities,
            ),
            2,
        )
        .framed
        .envelope(2)
        .unwrap();
        let gen2_fields: std::collections::BTreeMap<String, bool> = gen2_env.payload().unwrap();
        assert!(!gen2_fields.contains_key("network_modify"));
        assert!(!gen2_fields.contains_key("network_guest_trust"));

        let gen3_env = crate::runner::control::handler::Handler::handle(
            &control_ctx,
            microsandbox_protocol::control::ControlOperation::GenerationOne(
                microsandbox_protocol::control::ControlRequest::Capabilities,
            ),
            3,
        )
        .framed
        .envelope(3)
        .unwrap();
        let gen3_fields: std::collections::BTreeMap<String, bool> = gen3_env.payload().unwrap();
        assert_eq!(gen3_fields.get("network_modify"), Some(&true));
        assert_eq!(gen3_fields.get("network_guest_trust"), Some(&true));

        let sha256_pem = |pem: &str| {
            let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
            hex::encode(Sha256::digest(der.as_ref()))
        };

        let (ca_a_cert, ca_a_key) = generate_dedicated_ca().unwrap();
        let (ca_b_cert, ca_b_key) = generate_dedicated_ca().unwrap();
        let ca_a_cert_path = root.path().join("ca-a.pem");
        let ca_a_key_path = root.path().join("ca-a.key");
        let ca_b_cert_path = root.path().join("ca-b.pem");
        let ca_b_key_path = root.path().join("ca-b.key");
        fs::write(&ca_a_cert_path, &ca_a_cert).unwrap();
        fs::write(&ca_a_key_path, ca_a_key.as_str()).unwrap();
        fs::write(&ca_b_cert_path, &ca_b_cert).unwrap();
        fs::write(&ca_b_key_path, ca_b_key.as_str()).unwrap();

        assert!(
            executor
                .state
                .lock()
                .unwrap()
                .checkpoint
                .intercept_ca_sha256()
                .is_none()
        );

        let reply_limit = NETWORK_MODIFY_REPLY_BYTES;
        let run_modify = |executor: Arc<RuntimeControlExecutor>, modification: Value| async move {
            let modification: NetworkModification = serde_json::from_value(modification).unwrap();
            tokio::task::spawn_blocking(move || {
                executor.modify_network(
                    NetworkModify {
                        modification,
                        outbound_proxy_password: None,
                    },
                    reply_limit,
                )
            })
            .await
            .unwrap()
        };

        // Enable interception with CA A.
        run_modify(
            Arc::clone(&executor),
            json!({
                "tls": {
                    "enabled": true,
                    "intercept_ca": {
                        "cert_path": ca_a_cert_path,
                        "key_path": ca_a_key_path,
                    }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            executor
                .state
                .lock()
                .unwrap()
                .checkpoint
                .intercept_ca_sha256(),
            Some(sha256_pem(&ca_a_cert).as_str())
        );

        // Rotate interception CA to CA B.
        run_modify(
            Arc::clone(&executor),
            json!({
                "tls": {
                    "enabled": true,
                    "intercept_ca": {
                        "cert_path": ca_b_cert_path,
                        "key_path": ca_b_key_path,
                    }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            executor
                .state
                .lock()
                .unwrap()
                .checkpoint
                .intercept_ca_sha256(),
            Some(sha256_pem(&ca_b_cert).as_str())
        );

        // Disable interception.
        run_modify(
            Arc::clone(&executor),
            json!({
                "tls": {
                    "enabled": false,
                }
            }),
        )
        .await
        .unwrap();
        assert!(
            executor
                .state
                .lock()
                .unwrap()
                .checkpoint
                .intercept_ca_sha256()
                .is_none()
        );

        // Uncertain guest trust must refuse full checkpoint and full branch captures.
        executor.state.lock().unwrap().guest_trust_uncertain = true;
        let cp = executor.execute_legacy(ControlRequest::CheckpointCreate {
            checkpoint_id: "cp-uncertain".into(),
            intent: CheckpointCaptureIntent::FullSnapshot,
            record_integrity: false,
            guest_flush: None,
            retain_configuration: None,
            retain_configuration_storage: None,
            retain_configuration_block_capacity: None,
            retain_configuration_exec_limits: None,
            retain_configuration_freeze_resources: None,
        });
        assert!(!cp.ok);
        assert_eq!(cp.error_code.as_deref(), Some("guest_trust_unknown"));

        let branch = executor.execute_legacy(ControlRequest::BranchCreate {
            branch_id: "br-uncertain".into(),
            child_name: "child".into(),
            memory_cache_dir: root.path().to_path_buf(),
            record_integrity: false,
            guest_flush: None,
        });
        assert!(!branch.ok);
        assert_eq!(branch.error_code.as_deref(), Some("guest_trust_unknown"));

        workload.close();
        responder.abort();
    }
}
