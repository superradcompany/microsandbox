//! Build network edits and plan live policy or restart-backed settings changes.

#[cfg(feature = "local")]
use std::collections::BTreeSet;
#[cfg(feature = "local")]
use std::fmt::Display;

use ipnetwork::Ipv6Network;
#[cfg(feature = "local")]
use serde_json::Value;

#[cfg(feature = "local")]
use microsandbox_control_client::ModifyNetwork;
#[cfg(all(feature = "local", feature = "net"))]
use microsandbox_network::config::{
    EnvNetworkSecretResolver, NetworkBuilder, NetworkSecretResolver,
};
#[cfg(feature = "net")]
use microsandbox_network::policy::{
    Action as EngineAction, NetworkPolicy as EngineNetworkPolicy, Rule as EngineRule,
};
#[cfg(all(feature = "local", feature = "net"))]
use microsandbox_network::proxy::OutboundProxyConfig;
#[cfg(feature = "local")]
use microsandbox_protocol::control::{NetworkModify, SecretValue};
use microsandbox_types::modify::network::{
    DnsModification, HttpModification, NetworkInterfaceModification, NetworkModification,
    NetworkRateLimitModification, TlsModification,
};
#[cfg(feature = "local")]
use microsandbox_types::modify::{
    ChangeKind, ConfigPlannedChange, ModificationConflict, ModificationDisposition,
    ModificationPolicy, PlannedChange, SandboxModificationPatch, SandboxModificationPlan,
};
use microsandbox_types::{Action, OutboundProxy, PublishedPortSpec, SecretViolationAction};
#[cfg(feature = "local")]
use microsandbox_types::{NetworkPolicy, NetworkSpecPatch, Rule};

#[cfg(feature = "local")]
use super::local::ModificationPlanner;
#[cfg(feature = "local")]
use super::ports;
#[cfg(feature = "local")]
use crate::context::ControlSession;
#[cfg(feature = "local")]
use crate::sandbox::{SandboxConfig, SandboxStatus};
#[cfg(feature = "local")]
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
const NETWORK_POLICY_FIELD: &str = "network.policy";
#[cfg(feature = "local")]
const SECRET_FIELD: &str = "secret";

/// The one `network.secrets` field `modify` exposes; the rest belong to per-secret edits.
#[cfg(feature = "local")]
const VIOLATION_ACTION: &str = "violation_action";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Network edits configured by [`super::SandboxModificationBuilder::network`].
///
/// Omitted rules, defaults, and settings are preserved; full replacement is
/// explicit. The plan reports which edits the running sandbox can apply live.
#[derive(Clone, Default)]
pub struct NetworkModificationBuilder {
    pub(super) patch: NetworkModification,
}

/// One atomic `control.network.modify` request assembled from a plan's live network rows.
#[cfg(feature = "local")]
pub(super) struct LiveNetworkRequest {
    request: NetworkModify,
    /// Settings-only edits, applied to the recorded running configuration after success.
    settings: Option<NetworkModification>,
}

/// How a network edit reaches the sandbox.
#[cfg(feature = "local")]
#[derive(Debug, Clone, Copy)]
struct NetworkRoute {
    /// A running sandbox was edited without deferring to the next start.
    live_requested: bool,

    /// The running policy is unrecorded or differs from the saved policy.
    drift: bool,

    /// The edit requires a restart from saved configuration.
    restart: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
impl SandboxConfig {
    /// Apply restart-backed settings without changing policy or individual secrets.
    pub(super) fn apply_network_settings(
        &mut self,
        patch: &SandboxModificationPatch,
    ) -> MicrosandboxResult<()> {
        let Some(network) = &patch.network else {
            return Ok(());
        };

        network
            .apply_settings(&mut self.spec.network)
            .map_err(invalid_config)?;
        let overrides = self
            .caller_config_overrides
            .get_or_insert_with(Default::default);
        let mut recorded = serde_json::to_value(&overrides.spec.network)?;
        let mut requested = serde_json::to_value(network)?;
        if let Some(value) = requested
            .as_object_mut()
            .unwrap()
            .remove("max_tcp_connections")
        {
            requested
                .as_object_mut()
                .unwrap()
                .insert("max_connections".into(), value);
        }
        // Clearing a saved override restores inheritance on a later rebuild.
        clear_network_overrides(&mut recorded, &mut requested);
        let mut settings: NetworkSpecPatch = serde_json::from_value(requested)?;
        if ports::requested(patch)
            || network.ports_add.is_some()
            || network.ports_remove.is_some()
            || network.ports_replace.is_some()
        {
            settings.ports = Some(self.spec.network.ports.clone());
        }
        // Unlike inherited optional settings, proxy null is an explicit clear.
        settings.outbound_proxy = network.outbound_proxy.clone();
        if let Some(action) = &network.secret_violation_action {
            settings
                .secrets
                .get_or_insert_with(Default::default)
                .violation_action = Some(action.clone());
        }
        overrides.spec.network = serde_json::from_value(recorded)?;
        overrides.spec.network.overlay_mut(settings);
        Ok(())
    }

    /// Validate the final network configuration before any runtime mutation.
    pub(super) fn validate_network_settings(&self) -> MicrosandboxResult<()> {
        #[cfg(feature = "net")]
        {
            let network = self.local_network_config()?;

            network.policy.validate().map_err(invalid_config)?;
            if !network.tls.enabled && network.secrets.has_tls_identity_secrets() {
                return Err(MicrosandboxError::InvalidConfig(
                    "TLS interception is required by the configured secrets".into(),
                ));
            }
            ports::validate(&self.spec.network, &self.spec.network.ports)?;
            for limiter in network
                .rate_limiter
                .iter()
                .flat_map(|limits| [&limits.egress, &limits.ingress])
                .flatten()
            {
                limiter.validate().map_err(invalid_config)?;
            }
            if let Some(proxy) = network.outbound_proxy.clone() {
                OutboundProxyConfig::build(proxy).map_err(invalid_config)?;
            }

            // Pool bounds live on the builder setters, not on `build`, so replay them.
            let ipv4_pool = network.interface.ipv4_pool;
            let ipv6_pool = network.interface.ipv6_pool;
            let mut builder = NetworkBuilder::from_config(network);
            if let Some(pool) = ipv4_pool {
                builder = builder.ipv4_pool(pool);
            }
            if let Some(pool) = ipv6_pool {
                builder = builder.ipv6_pool(pool);
            }
            builder.build().map_err(invalid_config)?;

            Ok(())
        }

        #[cfg(not(feature = "net"))]
        Err(MicrosandboxError::InvalidConfig(
            "network modification requires the net feature".into(),
        ))
    }

    /// Parse and validate the configured policy, including defaults.
    pub(super) fn effective_network_policy(&self) -> MicrosandboxResult<NetworkPolicy> {
        #[cfg(feature = "net")]
        {
            let policy = self.local_network_config()?.policy;
            policy
                .validate()
                .map_err(|error| MicrosandboxError::InvalidConfig(error.to_string()))?;
            Ok(serde_json::from_value(serde_json::to_value(policy)?)?)
        }
        #[cfg(not(feature = "net"))]
        {
            let _ = self;
            Err(MicrosandboxError::InvalidConfig(
                "network policy modification requires the net feature".into(),
            ))
        }
    }

    /// Apply the patch to a policy copy and validate the result.
    pub(super) fn resolve_network_policy(
        &self,
        patch: &NetworkModification,
    ) -> MicrosandboxResult<NetworkPolicy> {
        let has_rule_or_default_edits = patch.rules_replace.is_some()
            || !patch.rules_add.is_empty()
            || !patch.rules_prepend.is_empty()
            || !patch.rules_remove.is_empty()
            || patch.default_egress.is_some()
            || patch.default_ingress.is_some();
        if patch.replace.is_some() && has_rule_or_default_edits {
            return Err(MicrosandboxError::InvalidConfig(
                "network policy replacement cannot be combined with rule or default edits".into(),
            ));
        }

        if patch.rules_replace.is_some()
            && (!patch.rules_add.is_empty()
                || !patch.rules_prepend.is_empty()
                || !patch.rules_remove.is_empty())
        {
            return Err(MicrosandboxError::InvalidConfig(
                "rule replacement cannot be combined with add, prepend, or remove edits".into(),
            ));
        }

        let mut policy = match &patch.replace {
            Some(policy) => policy.clone(),
            None => self.effective_network_policy()?,
        };

        if let Some(rules) = &patch.rules_replace {
            policy.rules = rules.clone();
        }

        let removals = self.normalize_rules(patch.rules_remove.clone())?;
        policy.rules.retain(|rule| !removals.contains(rule));
        policy
            .rules
            .splice(0..0, patch.rules_prepend.iter().cloned());
        policy.rules.extend(patch.rules_add.iter().cloned());

        if let Some(action) = patch.default_egress {
            policy.default_egress = action;
        }
        if let Some(action) = patch.default_ingress {
            policy.default_ingress = action;
        }

        // Use the same typed domain/IP parsing as sandbox creation before any live mutation.
        self.with_network_policy(policy).effective_network_policy()
    }

    /// Read the previous policy, allowing replacement of an invalid policy.
    fn policy_before(
        &self,
        patch: &NetworkModification,
    ) -> MicrosandboxResult<Option<NetworkPolicy>> {
        if patch.replace.is_some() {
            return Ok(self.effective_network_policy().ok());
        }
        self.effective_network_policy().map(Some)
    }

    /// Clone the configuration with the supplied policy.
    fn with_network_policy(&self, policy: NetworkPolicy) -> Self {
        let mut config = self.clone();
        config.spec.network.policy = Some(policy);
        config
    }

    /// Normalize rules through the stored-policy parser for equality checks.
    fn normalize_rules(&self, rules: Vec<Rule>) -> MicrosandboxResult<Vec<Rule>> {
        let policy = NetworkPolicy {
            rules,
            default_egress: Action::Deny,
            default_ingress: Action::Deny,
        };
        Ok(self
            .with_network_policy(policy)
            .effective_network_policy()?
            .rules)
    }
}

#[cfg(feature = "local")]
impl LiveNetworkRequest {
    /// Build the request for every live network row, or `None` when nothing is live.
    ///
    /// Policy and ports travel as complete replacements; settings travel as the caller's
    /// sparse edit, without fields the runtime only changes on restart.
    pub(super) fn from_plan(
        plan: &SandboxModificationPlan,
        patch: &SandboxModificationPatch,
        config: &SandboxConfig,
        policy: Option<&NetworkPolicy>,
    ) -> MicrosandboxResult<Option<Self>> {
        let live = |matches: &dyn Fn(&str) -> bool| {
            plan.changes.iter().any(|change| {
                matches!(change, PlannedChange::Config(change)
                    if matches(&change.field) && change.disposition == ModificationDisposition::Live)
            })
        };
        let policy_live = live(&|field| field == NETWORK_POLICY_FIELD);
        let ports_live = live(&|field| matches!(field, "port" | "network.ports"));
        let settings_live = live(&|field| {
            field.starts_with("network.")
                && !matches!(field, NETWORK_POLICY_FIELD | "network.ports")
        });
        if !policy_live && !ports_live && !settings_live {
            return Ok(None);
        }

        let settings = settings_live
            .then(|| patch.network.as_ref().map(live_settings))
            .flatten();
        let mut modification = settings.clone().unwrap_or_default();
        if policy_live {
            modification.replace = Some(
                policy
                    .cloned()
                    .ok_or_else(|| invalid_config("live network policy was not resolved"))?,
            );
        }
        if ports_live {
            let mut target = config.clone();
            target.apply_modification(patch);
            target.update_secrets(patch)?;
            target.apply_network_settings(patch)?;
            modification.ports_replace = Some(target.spec.network.ports);
        }
        let outbound_proxy_password = proxy_password(&modification)?;

        Ok(Some(Self {
            request: NetworkModify {
                modification,
                outbound_proxy_password,
            },
            settings,
        }))
    }

    /// Send the request and record what the runtime installed in the running configuration.
    pub(super) async fn send(
        self,
        session: &ControlSession,
        active: &mut SandboxConfig,
    ) -> MicrosandboxResult<()> {
        let expected_policy = self.request.modification.replace.clone();
        let expected_ports = self.request.modification.ports_replace.clone();
        let result = session
            .request(&ModifyNetwork(self.request))
            .await
            .map_err(MicrosandboxError::ControlClient)?;

        if result.policy != expected_policy
            || result.ports != expected_ports
            || result.settings != self.settings.is_some()
        {
            return Err(MicrosandboxError::Runtime(
                "runtime returned unexpected network state after a live update; inspect the sandbox before retrying".into(),
            ));
        }
        if let Some(policy) = result.policy {
            active.spec.network.policy = Some(policy);
        }
        if let Some(ports) = result.ports {
            active.spec.network.ports = ports;
        }
        if let Some(settings) = self.settings {
            active.apply_network_settings(&SandboxModificationPatch {
                network: Some(settings),
                ..Default::default()
            })?;
        }
        Ok(())
    }
}

#[cfg(feature = "local")]
impl ModificationPlanner<'_> {
    /// Add the network change or its conflict to the plan.
    pub(super) fn push_network_changes(&mut self) {
        let Some(patch) = &self.patch.network else {
            return;
        };

        if let Err(error) = self.plan_settings(patch) {
            self.conflicts.push(error);
            return;
        }
        if !patch.has_policy_changes() {
            return;
        }

        match self.plan_network(patch) {
            Ok(Some(change)) => self.changes.push(PlannedChange::Config(change)),
            Ok(None) => {}
            Err(error) => self.conflicts.push(ModificationConflict {
                field: NETWORK_POLICY_FIELD.into(),
                message: error.to_string(),
            }),
        }
    }

    /// Plan sparse settings against the saved and active configurations.
    fn plan_settings(&mut self, patch: &NetworkModification) -> Result<(), ModificationConflict> {
        if !patch.has_settings_changes() {
            return Ok(());
        }

        let target = self.validated_settings_target(patch)?;
        let (before, after) = self.settings_views(patch, &target)?;

        self.push_settings_changes(&before, &after)
    }

    /// Build the complete post-patch configuration and reject it if invalid.
    ///
    /// Secrets apply before settings, matching `apply`, so an explicit TLS edit
    /// observes the interception a TLS-identity secret already implied.
    fn validated_settings_target(
        &self,
        patch: &NetworkModification,
    ) -> Result<SandboxConfig, ModificationConflict> {
        if self.config.spec.deployment_profile == microsandbox_types::DeploymentProfile::MultiTenant
        {
            patch
                .validate_multi_tenant(&self.config.spec.network.nat64_prefixes)
                .map_err(settings_conflict)?;
        }
        let mut target = self.config.clone();
        target
            .update_secrets(self.patch)
            .map_err(|error| ModificationConflict {
                field: SECRET_FIELD.into(),
                message: error.to_string(),
            })?;
        target
            .apply_network_settings(self.patch)
            .map_err(settings_conflict)?;

        if patch.has_policy_changes() {
            let policy =
                target
                    .resolve_network_policy(patch)
                    .map_err(|error| ModificationConflict {
                        field: NETWORK_POLICY_FIELD.into(),
                        message: error.to_string(),
                    })?;
            target.spec.network.policy = Some(policy);
        }

        target
            .validate_network_settings()
            .map_err(settings_conflict)?;

        Ok(target)
    }

    /// Compare the target with saved state for deferral, or active state for immediate edits.
    ///
    /// The `after` view leaves secret edits out, since those own their own
    /// redacted rows, except for the interception an explicit TLS edit shares
    /// with them.
    fn settings_views(
        &self,
        patch: &NetworkModification,
        target: &SandboxConfig,
    ) -> Result<(Value, Value), ModificationConflict> {
        let mut settings_only = self.config.clone();
        settings_only
            .apply_network_settings(self.patch)
            .map_err(settings_conflict)?;

        if patch.tls.as_ref().is_some_and(|tls| !tls.is_empty()) {
            settings_only.spec.network.tls = target.spec.network.tls.clone();
        }
        let after = settings_only
            .spec
            .network
            .settings_view()
            .map_err(settings_conflict)?;
        let saved = self
            .config
            .spec
            .network
            .settings_view()
            .map_err(settings_conflict)?;
        if self.policy == ModificationPolicy::NextStart
            || !matches!(
                self.status,
                SandboxStatus::Running | SandboxStatus::Draining
            )
        {
            return Ok((saved, after));
        }

        // Reapplying a saved value must still activate it when the VM differs.
        // Compare saves against saved state so repeated next-start edits stay no-ops.
        if let Some(active) = self.active {
            let before = active
                .spec
                .network
                .settings_view()
                .map_err(settings_conflict)?;
            if self.policy == ModificationPolicy::NoRestart {
                // A live edit starts from what the VM is running. Applying it to
                // saved state would also activate unrelated next-start changes.
                let mut running = active.clone();
                if patch.tls.as_ref().is_some_and(|tls| !tls.is_empty()) {
                    let mut with_secrets = active.clone();
                    with_secrets
                        .update_secrets(self.patch)
                        .map_err(settings_conflict)?;
                    running.spec.network.tls = with_secrets.spec.network.tls;
                }
                running
                    .apply_network_settings(self.patch)
                    .map_err(settings_conflict)?;
                let live_after = running
                    .spec
                    .network
                    .settings_view()
                    .map_err(settings_conflict)?;
                if before != live_after {
                    return Ok((before, live_after));
                }
                return Ok((saved, after));
            }
            if before != after {
                return Ok((before, after));
            }
        }
        Ok((saved, after))
    }

    /// Record one row per changed network field, plus any explicitly requested
    /// live setting so callers can reconcile drift or refresh host CAs/credentials.
    fn push_settings_changes(
        &mut self,
        before: &Value,
        after: &Value,
    ) -> Result<(), ModificationConflict> {
        for key in settings_keys(before, after, self.patch.network.as_ref()) {
            let live = self.settings_live(key, before, after);
            if before.get(key) == after.get(key)
                && !live
                && !(key == "ports"
                    && self
                        .patch
                        .network
                        .as_ref()
                        .is_some_and(|patch| patch.ports_replace.is_some()))
            {
                continue;
            }

            if key == "ports" {
                let old: Vec<PublishedPortSpec> = serde_json::from_value(
                    before
                        .get(key)
                        .cloned()
                        .unwrap_or_else(|| Value::Array(Vec::new())),
                )
                .map_err(settings_conflict)?;
                let new: Vec<PublishedPortSpec> = serde_json::from_value(
                    after
                        .get(key)
                        .cloned()
                        .unwrap_or_else(|| Value::Array(Vec::new())),
                )
                .map_err(settings_conflict)?;
                self.push_port_rows("network.ports", &old, &new);
                continue;
            }

            // Per-secret changes have their own redacted plan entries.
            if key == "secrets" {
                let old = before
                    .get(key)
                    .and_then(|value| value.get(VIOLATION_ACTION));
                let new = after.get(key).and_then(|value| value.get(VIOLATION_ACTION));
                if old != new || live {
                    self.push_settings_change("network.secrets.violation_action", old, new, live)?;
                }
                continue;
            }

            self.push_settings_change(
                &format!("network.{key}"),
                before.get(key),
                after.get(key),
                live,
            )?;
        }

        Ok(())
    }

    fn push_settings_change(
        &mut self,
        field: &str,
        before: Option<&Value>,
        after: Option<&Value>,
        live: bool,
    ) -> Result<(), ModificationConflict> {
        let mut change = self.spec_change(
            field,
            ChangeKind::Updated,
            rendered(before)?,
            rendered(after)?,
            "network settings take effect when the sandbox restarts",
        );
        if live && let PlannedChange::Config(change) = &mut change {
            change.disposition = ModificationDisposition::Live;
            change.reason = None;
        }
        self.changes.push(change);

        Ok(())
    }

    /// Whether one settings row can apply to the running sandbox in place.
    ///
    /// The runtime applies the caller's sparse edit on top of its own settings, so a row is
    /// live only when this request edits the field and the running value matches the saved
    /// value it was planned against. Trust changes also need a guest agent that accepts live
    /// trust updates. The NIC and device rate limits always need a restart.
    fn settings_live(&self, key: &str, before: &Value, after: &Value) -> bool {
        let Some(patch) = &self.patch.network else {
            return false;
        };
        let Some(active) = self.active else {
            return false;
        };
        let edited = match key {
            "dns" => patch.dns.as_ref().is_some_and(|dns| !dns.is_empty()),
            "tls" => patch.tls.as_ref().is_some_and(|tls| !tls.is_empty()),
            "http" => patch.http.as_ref().is_some_and(|http| !http.is_empty()),
            "strict" => patch.strict.is_some(),
            "max_tcp_connections" => patch.max_tcp_connections.is_some(),
            "max_inbound_tcp_connections" => patch.max_inbound_tcp_connections.is_some(),
            "max_udp_connections" => patch.max_udp_connections.is_some(),
            "nat64_prefixes" => patch.nat64_prefixes.is_some(),
            "trust_host_cas" => patch.trust_host_cas.is_some() && self.live.guest_trust,
            "outbound_proxy" => patch.outbound_proxy.is_some(),
            "secrets" => patch.secret_violation_action.is_some(),
            _ => false,
        };
        if !edited
            || !self.is_running()
            || self.policy == ModificationPolicy::NextStart
            || !self.live.network
            || !active.spec.network.enabled
            || patch
                .enabled
                .is_some_and(|enabled| enabled != active.spec.network.enabled)
        {
            return false;
        }
        // Turning interception on or off, or changing its CA, changes what the guest must
        // trust. Only a guest agent that accepts live trust updates can follow it.
        if key == "tls"
            && !self.live.guest_trust
            && (patch
                .tls
                .as_ref()
                .is_some_and(|tls| tls.enabled.is_some() || tls.intercept_ca.is_some())
                || ["enabled", "intercept_ca"].iter().any(|field| {
                    before.get(key).and_then(|tls| tls.get(field))
                        != after.get(key).and_then(|tls| tls.get(field))
                }))
        {
            return false;
        }
        if self.policy == ModificationPolicy::NoRestart {
            return true;
        }
        let (Ok(running), Ok(saved)) = (
            active.spec.network.settings_view(),
            self.config.spec.network.settings_view(),
        ) else {
            return false;
        };
        running.get(key) == saved.get(key)
    }

    /// Resolve and classify an edit, skipping changes that need no application.
    fn plan_network(
        &self,
        patch: &NetworkModification,
    ) -> MicrosandboxResult<Option<ConfigPlannedChange>> {
        let route = self.network_route();
        let base = self.network_base(route, patch)?;

        let before = base.policy_before(patch)?;
        let after = base.resolve_network_policy(patch)?;

        let unchanged = before.as_ref() == Some(&after)
            && self.config.effective_network_policy().ok().as_ref() == Some(&after);
        if unchanged && !route.reconciles_drift(patch) {
            return Ok(None);
        }

        let (disposition, reason) = self.network_disposition(route, base);

        Ok(Some(ConfigPlannedChange {
            field: NETWORK_POLICY_FIELD.into(),
            change: ChangeKind::Updated,
            before: before.as_ref().map(serde_json::to_string).transpose()?,
            after: Some(serde_json::to_string(&after)?),
            disposition,
            reason,
        }))
    }

    /// Decide how a network edit reaches the sandbox.
    fn network_route(&self) -> NetworkRoute {
        let live_requested = self.is_running() && self.policy != ModificationPolicy::NextStart;
        let drift = live_requested
            && (self.active.is_none()
                || self.config.effective_network_policy().ok()
                    != self
                        .active
                        .and_then(|config| config.effective_network_policy().ok()));

        // Restart from saved configuration when an in-place edit is unavailable
        // or the running policy cannot safely serve as its base.
        let restart = live_requested
            && self.policy == ModificationPolicy::Restart
            && (!self.live.network || drift || self.changes.iter().any(|change| matches!(change,
                PlannedChange::Config(change) if change.field.starts_with("network.") && change.disposition == ModificationDisposition::RequiresRestart)));

        NetworkRoute {
            live_requested,
            drift,
            restart,
        }
    }

    /// Select the running or saved configuration and check for conflicting drift.
    fn network_base(
        &self,
        route: NetworkRoute,
        patch: &NetworkModification,
    ) -> MicrosandboxResult<&SandboxConfig> {
        if !route.is_live() {
            return Ok(self.config);
        }

        let active = self.active.ok_or_else(|| {
            MicrosandboxError::InvalidConfig(
                "running network policy is not recorded; restart before modifying it".into(),
            )
        })?;

        // An incremental edit needs the saved and running policies to agree;
        // only a full replacement can state the target outright.
        if patch.replace.is_none()
            && self.config.effective_network_policy()? != active.effective_network_policy()?
        {
            return Err(MicrosandboxError::InvalidConfig(
                "saved and running network policies differ; apply the changes with a restart, replace the complete policy, or save edits for the next start".into(),
            ));
        }

        Ok(active)
    }

    /// Classify when the resolved edit takes effect, and why.
    fn network_disposition(
        &self,
        route: NetworkRoute,
        base: &SandboxConfig,
    ) -> (ModificationDisposition, Option<String>) {
        let enabled = self
            .patch
            .network
            .as_ref()
            .and_then(|patch| patch.enabled)
            .unwrap_or(self.config.spec.network.enabled);
        // Disabling networking can also save policy edits for a later start.
        if (!enabled && !self.config.spec.network.enabled)
            || (route.is_live() && !base.spec.network.enabled)
        {
            return (
                ModificationDisposition::Unsupported,
                Some("sandbox networking is disabled".into()),
            );
        }

        if route.restart {
            return (
                ModificationDisposition::RequiresRestart,
                Some(
                    "applied when the sandbox restarts; existing TCP connections will close".into(),
                ),
            );
        }
        if route.is_live() && !self.live.network {
            return (
                ModificationDisposition::Unsupported,
                Some("runtime does not support live network policy updates; apply the change with a restart or save it for the next start".into()),
            );
        }

        if route.is_live() {
            return (
                ModificationDisposition::Live,
                Some(
                    "TCP connections denied by these rules close; allowed connections remain open"
                        .into(),
                ),
            );
        }

        if self.status.is_stopped() || self.policy == ModificationPolicy::NextStart {
            return (ModificationDisposition::NextStart, None);
        }

        (
            ModificationDisposition::Unsupported,
            Some("sandbox is in a lifecycle transition".into()),
        )
    }
}

impl NetworkModificationBuilder {
    /// Replace the accumulated network patch.
    pub fn with_patch(mut self, patch: NetworkModification) -> Self {
        self.patch = patch;
        self
    }

    /// Enable or disable networking. Disabling keeps the saved policy so it is
    /// available again when networking is re-enabled.
    pub fn enabled(mut self, value: bool) -> Self {
        self.patch.enabled = Some(value);
        self
    }

    /// Require hostname-based policy allows to use inspectable application authority.
    pub fn strict(mut self, value: bool) -> Self {
        self.patch.strict = Some(value);
        self
    }

    /// Cap concurrent TCP connections; zero means unlimited.
    pub fn max_tcp_connections(mut self, value: usize) -> Self {
        self.patch.max_tcp_connections = Some(Some(value));
        self
    }

    /// Drop the TCP connection cap so the deployment profile's default applies.
    pub fn clear_max_tcp_connections(mut self) -> Self {
        self.patch.max_tcp_connections = Some(None);
        self
    }

    /// Cap active inbound TCP connections across published ports; zero means unlimited.
    pub fn max_inbound_tcp_connections(mut self, value: usize) -> Self {
        self.patch.max_inbound_tcp_connections = Some(Some(value));
        self
    }

    /// Drop the inbound TCP cap so the runtime default applies.
    pub fn clear_max_inbound_tcp_connections(mut self) -> Self {
        self.patch.max_inbound_tcp_connections = Some(None);
        self
    }

    /// Cap concurrent UDP relay sessions; zero means unlimited.
    pub fn max_udp_connections(mut self, value: usize) -> Self {
        self.patch.max_udp_connections = Some(Some(value));
        self
    }

    /// Drop the UDP session cap so the deployment profile's default applies.
    pub fn clear_max_udp_connections(mut self) -> Self {
        self.patch.max_udp_connections = Some(None);
        self
    }

    /// Set the accept-queue depth for published TCP listeners, `1..=2147483647`.
    pub fn tcp_accept_queue_size(mut self, value: u32) -> Self {
        self.patch.tcp_accept_queue_size = Some(Some(value));
        self
    }

    /// Drop the accept-queue depth so the built-in default applies.
    pub fn clear_tcp_accept_queue_size(mut self) -> Self {
        self.patch.tcp_accept_queue_size = Some(None);
        self
    }

    /// Replace the NAT64 `/96` prefixes used for policy classification.
    /// An empty list removes them all.
    pub fn nat64_prefixes(mut self, value: Vec<Ipv6Network>) -> Self {
        self.patch.nat64_prefixes = Some(value);
        self
    }

    /// Copy the host's trusted root CAs into the guest trust store.
    pub fn trust_host_cas(mut self, value: bool) -> Self {
        self.patch.trust_host_cas = Some(value);
        self
    }

    /// Dial outbound sandbox connections through this proxy.
    pub fn outbound_proxy(mut self, value: OutboundProxy) -> Self {
        self.patch.outbound_proxy = Some(Some(value));
        self
    }

    /// Stop routing outbound connections through a proxy.
    pub fn clear_outbound_proxy(mut self) -> Self {
        self.patch.outbound_proxy = Some(None);
        self
    }

    /// Set the sandbox-wide action for a placeholder sent to a disallowed host.
    /// Per-secret overrides stay intact.
    pub fn secret_violation_action(mut self, value: SecretViolationAction) -> Self {
        self.patch.secret_violation_action = Some(value);
        self
    }

    /// Edit guest interface overrides, preserving omitted fields.
    pub fn interface(
        mut self,
        configure: impl FnOnce(NetworkInterfaceModification) -> NetworkInterfaceModification,
    ) -> Self {
        let patch = self.patch.interface.take().unwrap_or_default();
        self.patch.interface = Some(configure(patch));
        self
    }

    /// Edit DNS interception, preserving omitted fields.
    pub fn dns(mut self, configure: impl FnOnce(DnsModification) -> DnsModification) -> Self {
        let patch = self.patch.dns.take().unwrap_or_default();
        self.patch.dns = Some(configure(patch));
        self
    }

    /// Edit TLS interception, preserving omitted fields. Interception cannot be
    /// disabled while a configured secret requires verified TLS identity.
    pub fn tls(mut self, configure: impl FnOnce(TlsModification) -> TlsModification) -> Self {
        let patch = self.patch.tls.take().unwrap_or_default();
        self.patch.tls = Some(configure(patch));
        self
    }

    /// Edit HTTP denial responses, preserving omitted fields.
    pub fn http(mut self, configure: impl FnOnce(HttpModification) -> HttpModification) -> Self {
        let patch = self.patch.http.take().unwrap_or_default();
        self.patch.http = Some(configure(patch));
        self
    }

    /// Edit egress and ingress rate limits, preserving omitted fields.
    pub fn rate_limiter(
        mut self,
        configure: impl FnOnce(NetworkRateLimitModification) -> NetworkRateLimitModification,
    ) -> Self {
        let patch = self.patch.rate_limiter.take().flatten().unwrap_or_default();
        self.patch.rate_limiter = Some(Some(configure(patch)));
        self
    }

    /// Remove all rate limits, leaving both directions unlimited.
    pub fn clear_rate_limiter(mut self) -> Self {
        self.patch.rate_limiter = Some(None);
        self
    }

    /// Replace every published port. An empty list removes them all, and this
    /// cannot be combined with [`add_port`](Self::add_port) or
    /// [`remove_port`](Self::remove_port).
    pub fn replace_ports(mut self, ports: impl IntoIterator<Item = PublishedPortSpec>) -> Self {
        self.patch.ports_replace = Some(ports.into_iter().collect());
        self
    }

    /// Publish one host-to-guest mapping. A mapping that is already published
    /// is ignored; one that would claim a host port twice is rejected.
    pub fn add_port(mut self, port: PublishedPortSpec) -> Self {
        self.patch.ports_add.get_or_insert_with(Vec::new).push(port);
        self
    }

    /// Remove one published mapping, matching bind address, protocol, and both
    /// ports. An absent mapping is a no-op.
    pub fn remove_port(mut self, port: PublishedPortSpec) -> Self {
        self.patch
            .ports_remove
            .get_or_insert_with(Vec::new)
            .push(port);
        self
    }

    /// Replace all rules and defaults for future connections.
    /// Cannot be combined with rule or default edits.
    #[cfg(feature = "net")]
    pub fn replace_policy(mut self, policy: EngineNetworkPolicy) -> Self {
        let policy = serde_json::from_value(
            serde_json::to_value(policy).expect("serializable network policy"),
        )
        .expect("network policy matches the shared contract");
        self.patch.replace = Some(policy);
        self
    }

    /// Replace only the rules, preserving unspecified default actions.
    /// An empty list clears all rules. Cannot be combined with add_rule, prepend_rule, or remove_rule.
    #[cfg(feature = "net")]
    pub fn replace_rules(mut self, rules: impl IntoIterator<Item = EngineRule>) -> Self {
        self.patch.rules_replace = Some(rules.into_iter().map(Into::into).collect());
        self
    }

    /// Change the default action for unmatched outgoing traffic.
    #[cfg(feature = "net")]
    pub fn default_egress(mut self, action: EngineAction) -> Self {
        self.patch.default_egress = Some(match action {
            EngineAction::Allow => Action::Allow,
            EngineAction::Deny => Action::Deny,
        });
        self
    }

    /// Change the default action for unmatched incoming traffic.
    #[cfg(feature = "net")]
    pub fn default_ingress(mut self, action: EngineAction) -> Self {
        self.patch.default_ingress = Some(match action {
            EngineAction::Allow => Action::Allow,
            EngineAction::Deny => Action::Deny,
        });
        self
    }

    /// Append a rule after existing rules. The first matching rule wins.
    #[cfg(feature = "net")]
    pub fn add_rule(mut self, rule: EngineRule) -> Self {
        self.patch.rules_add.push(rule.into());
        self
    }

    /// Place a rule before existing rules. Repeated prepends retain caller order.
    #[cfg(feature = "net")]
    pub fn prepend_rule(mut self, rule: EngineRule) -> Self {
        self.patch.rules_prepend.push(rule.into());
        self
    }

    /// Remove every structurally matching rule; an absent rule is a no-op.
    #[cfg(feature = "net")]
    pub fn remove_rule(mut self, rule: EngineRule) -> Self {
        self.patch.rules_remove.push(rule.into());
        self
    }
}

#[cfg(feature = "local")]
impl NetworkRoute {
    /// Whether to apply the edit over the control socket.
    fn is_live(self) -> bool {
        self.live_requested && !self.restart
    }

    /// Keep restarts that repair drift and explicit live replacements, even if unchanged.
    fn reconciles_drift(self, patch: &NetworkModification) -> bool {
        (self.restart && self.drift) || (self.is_live() && patch.replace.is_some())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Copy only the settings the running engine changes in place.
///
/// Trust edits are included as-is: the plan only reaches the live path when every changed
/// row is live, and an unchanged trust setting leaves the guest's trust as it is.
#[cfg(feature = "local")]
fn live_settings(patch: &NetworkModification) -> NetworkModification {
    NetworkModification {
        dns: patch.dns.clone(),
        tls: patch.tls.clone().filter(|tls| !tls.is_empty()),
        trust_host_cas: patch.trust_host_cas,
        http: patch.http.clone(),
        strict: patch.strict,
        max_tcp_connections: patch.max_tcp_connections,
        max_inbound_tcp_connections: patch.max_inbound_tcp_connections,
        max_udp_connections: patch.max_udp_connections,
        nat64_prefixes: patch.nat64_prefixes.clone(),
        outbound_proxy: patch.outbound_proxy.clone(),
        secret_violation_action: patch.secret_violation_action.clone(),
        ..Default::default()
    }
}

/// Resolve a new proxy's password in the caller's process; the runtime never reads it.
#[cfg(feature = "local")]
fn proxy_password(modification: &NetworkModification) -> MicrosandboxResult<Option<SecretValue>> {
    let source = match &modification.outbound_proxy {
        Some(Some(OutboundProxy::HttpConnect {
            credentials: Some(credentials),
            ..
        })) => &credentials.password,
        Some(Some(OutboundProxy::Socks5 {
            credentials: Some(credentials),
            ..
        })) => &credentials.password,
        _ => return Ok(None),
    };

    #[cfg(feature = "net")]
    {
        let password = EnvNetworkSecretResolver
            .resolve(source)
            .map_err(|error| invalid_config(format!("outbound proxy password: {error}")))?;
        Ok(Some(SecretValue(password.as_str().to_owned())))
    }
    #[cfg(not(feature = "net"))]
    {
        let _ = source;
        Err(invalid_config(
            "outbound proxy credentials require the net feature",
        ))
    }
}

/// Attribute a settings failure to the network field as a whole.
#[cfg(feature = "local")]
fn settings_conflict(error: impl Display) -> ModificationConflict {
    ModificationConflict {
        field: "network".into(),
        message: error.to_string(),
    }
}

/// Surface an engine validation failure as a configuration error.
#[cfg(feature = "local")]
fn invalid_config(error: impl Display) -> MicrosandboxError {
    MicrosandboxError::InvalidConfig(error.to_string())
}

/// Every network field name present in either diff view, in a stable order.
#[cfg(feature = "local")]
fn settings_keys<'a>(
    before: &'a Value,
    after: &'a Value,
    patch: Option<&NetworkModification>,
) -> BTreeSet<&'a str> {
    let mut keys: BTreeSet<&'a str> = [before, after]
        .into_iter()
        .flat_map(|view| view.as_object().expect("network object").keys())
        .map(String::as_str)
        .collect();
    if let Some(patch) = patch {
        for (key, present) in [
            ("dns", patch.dns.as_ref().is_some_and(|dns| !dns.is_empty())),
            ("tls", patch.tls.as_ref().is_some_and(|tls| !tls.is_empty())),
            (
                "http",
                patch.http.as_ref().is_some_and(|http| !http.is_empty()),
            ),
            ("strict", patch.strict.is_some()),
            ("max_tcp_connections", patch.max_tcp_connections.is_some()),
            (
                "max_inbound_tcp_connections",
                patch.max_inbound_tcp_connections.is_some(),
            ),
            ("max_udp_connections", patch.max_udp_connections.is_some()),
            ("nat64_prefixes", patch.nat64_prefixes.is_some()),
            ("trust_host_cas", patch.trust_host_cas.is_some()),
            ("outbound_proxy", patch.outbound_proxy.is_some()),
            ("secrets", patch.secret_violation_action.is_some()),
        ] {
            if present {
                keys.insert(key);
            }
        }
    }
    keys
}

/// Render a diff view's field for the plan's before/after columns.
#[cfg(feature = "local")]
fn rendered(value: Option<&Value>) -> Result<Option<String>, ModificationConflict> {
    value
        .map(serde_json::to_string)
        .transpose()
        .map_err(settings_conflict)
}

/// Remove explicitly cleared overrides before decoding the sparse configuration patch.
#[cfg(feature = "local")]
fn clear_network_overrides(recorded: &mut serde_json::Value, requested: &mut serde_json::Value) {
    let Some(fields) = requested.as_object_mut() else {
        return;
    };
    fields.retain(|key, value| {
        if value.is_null() {
            if let Some(recorded) = recorded.as_object_mut() {
                recorded.remove(key);
            }
            return false;
        }
        if let Some(previous) = recorded.get_mut(key) {
            clear_network_overrides(previous, value);
        } else {
            clear_network_overrides(&mut serde_json::Value::Null, value);
        }
        true
    });
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, feature = "local", feature = "net"))]
mod tests {
    use super::super::local::LiveControl;
    use microsandbox_types::modify::SandboxModificationPatch;
    use microsandbox_types::{Destination, Direction};

    use crate::sandbox::SandboxStatus;

    use super::*;

    fn rule(domain: &str, action: Action) -> Rule {
        Rule {
            direction: Direction::Egress,
            destination: Destination::Domain(domain.into()),
            protocols: vec![],
            ports: vec![],
            action,
        }
    }

    /// Plan the network part of `patch` for a running sandbox.
    fn plan_network(
        saved: &SandboxConfig,
        active: &SandboxConfig,
        patch: &SandboxModificationPatch,
        live_policy_updates: bool,
        policy: ModificationPolicy,
    ) -> (Vec<PlannedChange>, Vec<ModificationConflict>) {
        let mut planner = ModificationPlanner::new(
            "test".into(),
            SandboxStatus::Running,
            saved,
            Some(active),
            LiveControl {
                network: live_policy_updates,
                ..Default::default()
            },
            patch,
            policy,
        );
        planner.push_network_changes();
        (planner.changes, planner.conflicts)
    }

    #[test]
    fn replacing_rules_preserves_defaults_unless_overridden() {
        let mut config = SandboxConfig::default();
        config.spec.network.policy = Some(NetworkPolicy {
            rules: vec![rule("old.example", Action::Allow)],
            default_egress: Action::Allow,
            default_ingress: Action::Deny,
        });
        for rules in [vec![], vec![rule("new.example", Action::Deny)]] {
            for (egress, ingress) in [
                (None, None),
                (Some(Action::Deny), None),
                (None, Some(Action::Allow)),
            ] {
                let patch = NetworkModification {
                    rules_replace: Some(rules.clone()),
                    default_egress: egress,
                    default_ingress: ingress,
                    ..Default::default()
                };
                let result = config.resolve_network_policy(&patch).unwrap();
                assert_eq!(result.rules, rules);
                assert_eq!(result.default_egress, egress.unwrap_or(Action::Allow));
                assert_eq!(result.default_ingress, ingress.unwrap_or(Action::Deny));
            }
        }

        for conflicting in [
            NetworkModification {
                rules_add: vec![rule("extra.example", Action::Allow)],
                ..Default::default()
            },
            NetworkModification {
                rules_prepend: vec![rule("extra.example", Action::Allow)],
                ..Default::default()
            },
            NetworkModification {
                rules_remove: vec![rule("old.example", Action::Allow)],
                ..Default::default()
            },
            NetworkModification {
                replace: Some(config.effective_network_policy().unwrap()),
                ..Default::default()
            },
        ] {
            let patch = NetworkModification {
                rules_replace: Some(vec![]),
                ..conflicting
            };
            assert!(config.resolve_network_policy(&patch).is_err());
        }
    }

    #[test]
    fn network_edits_preserve_order_defaults_and_unmentioned_rules() {
        let mut config = SandboxConfig::default();
        config.spec.network.policy = Some(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
            rules: vec![
                rule("remove.example", Action::Deny),
                rule("keep.example", Action::Allow),
            ],
        });
        let patch = NetworkModification {
            rules_remove: vec![rule("REMOVE.example", Action::Deny)],
            rules_prepend: vec![
                rule("first.example", Action::Deny),
                rule("second.example", Action::Allow),
            ],
            rules_add: vec![rule("last.example", Action::Allow)],
            ..Default::default()
        };
        let result = config.resolve_network_policy(&patch).unwrap();
        assert_eq!(
            result.rules,
            vec![
                rule("first.example", Action::Deny),
                rule("second.example", Action::Allow),
                rule("keep.example", Action::Allow),
                rule("last.example", Action::Allow)
            ]
        );
        assert_eq!(result.default_ingress, Action::Allow);
        assert_eq!(result.default_egress, Action::Deny);
    }

    #[test]
    fn explicit_live_replacement_reconciles_even_when_saved_policy_matches() {
        let config = SandboxConfig::default();
        let patch = SandboxModificationPatch {
            network: Some(NetworkModification {
                replace: Some(config.effective_network_policy().unwrap()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let (changes, conflicts) = plan_network(
            &config,
            &config,
            &patch,
            true,
            ModificationPolicy::NoRestart,
        );

        assert!(conflicts.is_empty());
        assert!(matches!(&changes[0], PlannedChange::Config(change)
            if change.disposition == ModificationDisposition::Live));
    }

    #[test]
    fn full_replacement_recovers_an_invalid_existing_policy() {
        let mut config = SandboxConfig::default();
        let mut invalid_rule = rule("example.com", Action::Allow);
        invalid_rule.destination = Destination::DomainSuffix("com".into());
        config.spec.network.policy = Some(NetworkPolicy {
            rules: vec![invalid_rule],
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
        });
        assert!(config.effective_network_policy().is_err());
        let replacement = NetworkPolicy {
            rules: vec![rule("api.example.com", Action::Allow)],
            default_egress: Action::Deny,
            default_ingress: Action::Allow,
        };
        let patch = SandboxModificationPatch {
            network: Some(NetworkModification {
                replace: Some(replacement.clone()),
                ..Default::default()
            }),
            ..Default::default()
        };

        for mode in [ModificationPolicy::NoRestart, ModificationPolicy::NextStart] {
            let (changes, conflicts) = plan_network(&config, &config, &patch, true, mode);

            assert!(conflicts.is_empty(), "{conflicts:?}");
            assert_eq!(changes.len(), 1);
            assert_eq!(
                config
                    .resolve_network_policy(patch.network.as_ref().unwrap())
                    .unwrap(),
                replacement
            );
        }
    }

    #[test]
    fn empty_patch_leaves_an_implicit_policy_unchanged() {
        let config = SandboxConfig::default();
        assert!(config.spec.network.policy.is_none());
        let patch = SandboxModificationPatch {
            network: Some(NetworkModification::default()),
            ..Default::default()
        };

        for (live, mode) in [
            (true, ModificationPolicy::NoRestart),
            (false, ModificationPolicy::Restart),
        ] {
            let (changes, conflicts) = plan_network(&config, &config, &patch, live, mode);

            assert!(conflicts.is_empty());
            assert!(changes.is_empty());
        }
    }

    #[test]
    fn live_network_edits_refuse_pending_policy_and_old_runtime_but_next_start_preserves_active() {
        let active = SandboxConfig::default();
        let mut saved = active.clone();
        saved.spec.network.policy = Some(NetworkPolicy {
            default_egress: Action::Deny,
            default_ingress: Action::Deny,
            rules: vec![],
        });
        let patch = SandboxModificationPatch {
            network: Some(NetworkModification {
                rules_add: vec![rule("dependency.example", Action::Allow)],
                ..Default::default()
            }),
            ..Default::default()
        };

        // An incremental live edit cannot reconcile saved-versus-running drift.
        let (changes, conflicts) =
            plan_network(&saved, &active, &patch, true, ModificationPolicy::NoRestart);
        assert_eq!(conflicts.len(), 1);
        assert!(changes.is_empty());

        // The next-start path plans against saved config and leaves the running policy alone.
        let (changes, conflicts) = plan_network(
            &saved,
            &active,
            &patch,
            false,
            ModificationPolicy::NextStart,
        );
        assert!(conflicts.is_empty());
        assert!(
            matches!(&changes[0], PlannedChange::Config(change) if change.disposition == ModificationDisposition::NextStart)
        );
        assert_ne!(
            saved.effective_network_policy().unwrap(),
            active.effective_network_policy().unwrap()
        );

        // A runtime without live policy updates cannot serve the same edit in place.
        let (changes, _) = plan_network(
            &active,
            &active,
            &patch,
            false,
            ModificationPolicy::NoRestart,
        );
        assert!(
            matches!(&changes[0], PlannedChange::Config(change) if change.disposition == ModificationDisposition::Unsupported)
        );
    }

    fn live_plan(
        saved: &SandboxConfig,
        live: LiveControl,
        network: serde_json::Value,
    ) -> (SandboxModificationPatch, SandboxModificationPlan) {
        let patch: SandboxModificationPatch =
            serde_json::from_value(serde_json::json!({ "network": network })).unwrap();
        let plan = ModificationPlanner::new(
            "trust".into(),
            SandboxStatus::Running,
            saved,
            Some(saved),
            live,
            &patch,
            ModificationPolicy::NoRestart,
        )
        .build();
        assert!(plan.conflicts.is_empty(), "{network}: {:?}", plan.conflicts);
        (patch, plan)
    }

    fn disposition(plan: &SandboxModificationPlan, field: &str) -> ModificationDisposition {
        plan.changes
            .iter()
            .find_map(|change| match change {
                PlannedChange::Config(change) if change.field == field => Some(change.disposition),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no {field} row in {:?}", plan.changes))
    }

    #[test]
    fn guest_trust_changes_follow_the_guest_agent_capability() {
        let mut saved = SandboxConfig::default();
        saved
            .apply_network_settings(
                &serde_json::from_value(serde_json::json!({"network": {"tls": {"enabled": true}}}))
                    .unwrap(),
            )
            .unwrap();
        let old_guest = LiveControl {
            network: true,
            ..Default::default()
        };
        let new_guest = LiveControl {
            network: true,
            guest_trust: true,
            ..Default::default()
        };
        let ca = serde_json::json!({"tls": {"intercept_ca": {
            "cert_path": "/host/ca.pem", "key_path": "/host/ca.key"
        }}});

        for (network, field, old, new) in [
            // Interception details never change what the guest trusts.
            (
                serde_json::json!({"tls": {"bypass": ["*.internal"]}}),
                "network.tls",
                ModificationDisposition::Live,
                ModificationDisposition::Live,
            ),
            (
                ca,
                "network.tls",
                ModificationDisposition::RequiresRestart,
                ModificationDisposition::Live,
            ),
            (
                serde_json::json!({"tls": {"enabled": false}}),
                "network.tls",
                ModificationDisposition::RequiresRestart,
                ModificationDisposition::Live,
            ),
            (
                serde_json::json!({"trust_host_cas": true}),
                "network.trust_host_cas",
                ModificationDisposition::RequiresRestart,
                ModificationDisposition::Live,
            ),
        ] {
            let (_, plan) = live_plan(&saved, old_guest, network.clone());
            assert_eq!(disposition(&plan, field), old, "old guest: {network}");
            let (_, plan) = live_plan(&saved, new_guest, network.clone());
            assert_eq!(disposition(&plan, field), new, "new guest: {network}");
        }
    }

    #[test]
    fn interface_changes_always_restart() {
        let saved = SandboxConfig::default();
        for interface in [
            serde_json::json!({"mac": [2, 0, 0, 0, 0, 9]}),
            serde_json::json!({"mtu": 1400}),
            serde_json::json!({"ipv4_address": "100.96.0.9"}),
            serde_json::json!({"ipv4_pool": "100.96.0.0/16"}),
            serde_json::json!({"ipv6_address": "fd00::9"}),
            serde_json::json!({"ipv6_pool": "fd00::/64"}),
        ] {
            let live = LiveControl {
                network: true,
                guest_trust: true,
                ..Default::default()
            };
            let (_, plan) = live_plan(&saved, live, serde_json::json!({ "interface": interface }));
            assert_eq!(
                disposition(&plan, "network.interface"),
                ModificationDisposition::RequiresRestart,
                "{interface}"
            );
        }
        let live = LiveControl {
            network: true,
            guest_trust: true,
            ..Default::default()
        };
        let (_, queue_plan) = live_plan(
            &saved,
            live,
            serde_json::json!({ "tcp_accept_queue_size": 2048 }),
        );
        assert_eq!(
            disposition(&queue_plan, "network.tcp_accept_queue_size"),
            ModificationDisposition::RequiresRestart
        );
    }

    #[test]
    fn live_request_carries_every_live_row_and_no_restart_fields() {
        let saved = SandboxConfig::default();
        let live = LiveControl {
            network: true,
            guest_trust: true,
            ..Default::default()
        };
        let network = serde_json::json!({
            // Unchanged restart-only values produce no row and must not reach the runtime.
            "enabled": true,
            "interface": {},
            "rules_add": [{"direction": "egress", "destination": {"domain": "api.example"}, "action": "allow"}],
            "dns": {"query_timeout_ms": 1500},
            "strict": true,
            "tls": {"bypass": ["*.internal"]},
        });
        let (patch, plan) = live_plan(&saved, live, network);
        let policy = saved
            .resolve_network_policy(patch.network.as_ref().unwrap())
            .unwrap();
        let request = LiveNetworkRequest::from_plan(&plan, &patch, &saved, Some(&policy))
            .unwrap()
            .expect("live rows produce one request");
        let modification = &request.request.modification;
        assert_eq!(modification.replace.as_ref(), Some(&policy));
        assert!(modification.rules_add.is_empty());
        assert!(modification.ports_replace.is_none());
        assert!(modification.enabled.is_none() && modification.interface.is_none());
        assert_eq!(
            modification.dns.as_ref().unwrap().query_timeout_ms,
            Some(1500)
        );
        assert_eq!(modification.strict, Some(true));
        assert!(modification.tls.as_ref().unwrap().bypass.is_some());
        assert!(request.request.outbound_proxy_password.is_none());
        assert!(request.settings.is_some());

        // Without live rows there is nothing to send.
        let (patch, plan) = live_plan(
            &saved,
            LiveControl::default(),
            serde_json::json!({"dns": {"query_timeout_ms": 1500}}),
        );
        assert!(
            LiveNetworkRequest::from_plan(&plan, &patch, &saved, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn explicit_live_settings_reconcile_even_when_recorded_values_match() {
        let mut saved = SandboxConfig::default();
        saved.spec.network.enabled = true;
        saved.spec.network.strict = true;
        saved.spec.network.trust_host_cas = true;
        let live = LiveControl {
            network: true,
            guest_trust: true,
            ..Default::default()
        };

        // Re-applying `strict: true` and `trust_host_cas: true` on a running sandbox
        // must still emit live rows and send the live request to reconcile drift or
        // refresh host CAs, even though the recorded config already matches.
        let (patch, plan) = live_plan(
            &saved,
            live,
            serde_json::json!({
                "strict": true,
                "trust_host_cas": true,
                "outbound_proxy": null
            }),
        );
        let fields: BTreeSet<&str> = plan
            .changes
            .iter()
            .filter_map(|change| match change {
                PlannedChange::Config(change)
                    if change.disposition == ModificationDisposition::Live =>
                {
                    Some(change.field.as_str())
                }
                _ => None,
            })
            .collect();
        assert!(fields.contains("network.strict"));
        assert!(fields.contains("network.trust_host_cas"));
        assert!(fields.contains("network.outbound_proxy"));

        let request = LiveNetworkRequest::from_plan(&plan, &patch, &saved, None)
            .unwrap()
            .expect("reconciliation request must be sent");
        assert_eq!(request.request.modification.strict, Some(true));
        assert_eq!(request.request.modification.trust_host_cas, Some(true));
        assert_eq!(request.request.modification.outbound_proxy, Some(None));
    }
}
