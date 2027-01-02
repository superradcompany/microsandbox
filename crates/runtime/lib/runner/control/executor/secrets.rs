//! Stage new proxy bindings, managed TLS trust and guest placeholders for one catalog commit.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use microsandbox_network::network::{GuestTrust, NetworkSettingsHandle, PreparedNetworkSettings};
use microsandbox_network::secrets::handle::SecretsHandle;
use microsandbox_protocol::control::{ControlError, ErrorEffect, SecretChange, SecretInstallBatch};
use microsandbox_protocol::exec::ExecDefaultsUpdateRequest;
use microsandbox_types::modify::{NetworkModification, TlsModification};
use microsandbox_types::{EnvVar, HostPattern, SecretEntry, SecretsConfig, TlsConfig};
use serde_json::{Map, Value};

use super::{RuntimeControlExecutor, network::intercept_digest};
use crate::checkpoint::CheckpointCoordinator;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct SecretInstallation<'a> {
    pub executor: &'a RuntimeControlExecutor,
    pub batch: &'a SecretInstallBatch,
    pub checkpoint: &'a mut CheckpointCoordinator,
    pub trust_uncertain: &'a mut bool,
    pub placeholder_owners: &'a mut PlaceholderOwners,
}

/// Processes can retain placeholders for the entire boot. Keep only the
/// placeholder and its original environment name, never the resolved value.
#[derive(Default)]
pub(super) struct PlaceholderOwners {
    bindings: BTreeMap<String, BTreeSet<String>>,
}

struct Interception {
    previous: GuestTrust,
    prepared: PreparedNetworkSettings,
    digest: String,
}

pub(super) struct PreparedSecrets<'a> {
    installation: SecretInstallation<'a>,
    handle: &'a SecretsHandle,
    settings: &'a NetworkSettingsHandle,
    snapshot: SecretsConfig,
    interception: Option<Interception>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PlaceholderOwners {
    pub(super) fn record(&mut self, config: &SecretsConfig) {
        for entry in &config.secrets {
            self.bindings
                .entry(entry.placeholder.clone())
                .or_default()
                .insert(entry.env_var.clone());
        }
    }

    fn validate_additions(
        &self,
        batch: &SecretInstallBatch,
        target: &SecretsConfig,
    ) -> Result<(), ControlError> {
        for entry in &target.secrets {
            if batch.additions.contains_key(&entry.env_var)
                && self
                    .bindings
                    .get(&entry.placeholder)
                    .is_some_and(|owners| owners.iter().any(|owner| owner != &entry.env_var))
            {
                return Err(ControlError::rejected(
                    "invalid_request",
                    "another secret used this placeholder during this boot. Choose a different placeholder or restart the sandbox",
                ));
            }
        }
        Ok(())
    }
}

impl<'a> SecretInstallation<'a> {
    /// Build both views from the checked catalog entry. Only the proxy copy receives values.
    pub(super) async fn prepare(
        self,
        active: &mut Map<String, Value>,
        desired: &Value,
        defaults: &mut ExecDefaultsUpdateRequest,
    ) -> Result<PreparedSecrets<'a>, ControlError> {
        let handle = self.executor.secrets.as_ref().ok_or_else(unavailable)?;
        let settings = self
            .executor
            .network_settings
            .as_ref()
            .ok_or_else(unavailable)?;
        // The active view already includes any environment changes in this batch.
        let environment: Vec<EnvVar> = active
            .get("env")
            .filter(|value| !value.is_null())
            .map(|value| serde_json::from_value(value.clone()))
            .transpose()
            .map_err(|_| invalid())?
            .unwrap_or_default();
        let network = active
            .get_mut("network")
            .and_then(Value::as_object_mut)
            .ok_or_else(unavailable)?;
        if network.get("enabled").and_then(Value::as_bool) != Some(true) {
            return Err(unavailable());
        }
        let mut recorded: SecretsConfig = network
            .get("secrets")
            .filter(|v| !v.is_null())
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()
            .map_err(|_| invalid())?
            .unwrap_or_default();
        let target: SecretsConfig = serde_json::from_value(
            desired
                .pointer("/network/secrets")
                .ok_or_else(invalid)?
                .clone(),
        )
        .map_err(|_| invalid())?;
        let mut snapshot = (*handle.load()).clone();
        stage_entries(
            self.batch,
            &target,
            &mut recorded,
            &mut snapshot,
            defaults,
            &environment,
            self.placeholder_owners,
        )?;
        network.insert(
            "secrets".into(),
            serde_json::to_value(&recorded).map_err(|_| invalid())?,
        );

        let mut interception = None;
        if snapshot.has_tls_identity_secrets() {
            let previous = settings.guest_trust();
            if previous.interception_ca.is_none() {
                if !self.executor.network_guest_trust_supported() {
                    return Err(unavailable());
                }
                let patch = NetworkModification {
                    tls: Some(TlsModification {
                        enabled: Some(true),
                        ..Default::default()
                    }),
                    ..Default::default()
                };
                let prepared = settings.prepare(&patch, None).await.map_err(|_| {
                    ControlError::rejected(
                        "configuration_not_applied",
                        "could not enable TLS interception for the new secret",
                    )
                })?;
                let digest = intercept_digest(&prepared)?.ok_or_else(unavailable)?;
                interception = Some(Interception {
                    previous,
                    prepared,
                    digest,
                });
            }
            let tls = network.entry("tls").or_insert(Value::Null);
            if tls.is_null() {
                *tls = serde_json::json!(TlsConfig::default());
            }
            tls.as_object_mut()
                .ok_or_else(invalid)?
                .insert("enabled".into(), Value::Bool(true));
        }
        Ok(PreparedSecrets {
            installation: self,
            handle,
            settings,
            snapshot,
            interception,
        })
    }
}

impl PreparedSecrets<'_> {
    pub(super) async fn install_trust(&mut self) -> Result<(), ControlError> {
        if let Some(tls) = &self.interception
            && let Err(error) = self
                .installation
                .executor
                .update_guest_trust(tls.prepared.guest_trust())
                .await
        {
            *self.installation.trust_uncertain = error.effect == ErrorEffect::Unknown;
            return Err(error);
        }
        Ok(())
    }

    pub(super) async fn rollback_trust(&mut self) -> Result<(), ControlError> {
        if let Some(tls) = &self.interception
            && self
                .installation
                .executor
                .update_guest_trust(&tls.previous)
                .await
                .is_err()
        {
            *self.installation.trust_uncertain = true;
            return Err(unknown(
                "failed to restore guest trust after a rejected secret installation",
            ));
        }
        Ok(())
    }

    /// New execs stay gated until interception is active and the guest acknowledges its defaults.
    pub(super) fn publish(self) -> Result<(), ControlError> {
        if let Some(tls) = self.interception {
            tls.prepared.publish();
            self.installation
                .checkpoint
                .set_intercept_ca_sha256(Some(tls.digest));
            if !self.settings.wait_for_enforcement(Duration::from_secs(5)) {
                return Err(unknown(
                    "TLS activation was not confirmed after saving the secret",
                ));
            }
        }
        self.installation.placeholder_owners.record(&self.snapshot);
        self.handle.publish(self.snapshot);
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn stage_entries(
    batch: &SecretInstallBatch,
    target: &SecretsConfig,
    recorded: &mut SecretsConfig,
    snapshot: &mut SecretsConfig,
    defaults: &mut ExecDefaultsUpdateRequest,
    environment: &[EnvVar],
    owners: &PlaceholderOwners,
) -> Result<(), ControlError> {
    if batch.additions.is_empty()
        && !batch
            .changes
            .iter()
            .any(|change| matches!(change, SecretChange::Remove { .. }))
    {
        return Err(invalid());
    }
    // Removing the old binding below must not make its placeholder available.
    owners.validate_additions(batch, target)?;

    // Existing bindings may have pending policy changes. Apply only the requested
    // fields, retaining unrelated source references and already-resolved values.
    for change in &batch.changes {
        match change {
            SecretChange::Remove { name } => {
                if target.contains_env_var(name) || batch.additions.contains_key(name) {
                    return Err(invalid());
                }
                // A combined TLS shutdown can already have withdrawn the
                // proxy binding while its guest default is still installed.
                if (recorded.contains_env_var(name) || snapshot.contains_env_var(name))
                    && !environment.iter().any(|var| var.key == *name)
                {
                    defaults.env_set.retain(|assignment| {
                        assignment
                            .split_once('=')
                            .is_none_or(|(key, _)| key != name)
                    });
                    if !defaults.env_remove.contains(name) {
                        defaults.env_remove.push(name.clone());
                    }
                }
                recorded.secrets.retain(|entry| entry.env_var != *name);
                snapshot.secrets.retain(|entry| entry.env_var != *name);
            }
            SecretChange::Rotate { name, value } => {
                let desired = referenced_entry(target, name)?;
                let saved = entry_mut(recorded, name)?;
                saved.source = desired.source.clone();
                saved.value.clear();
                let live = entry_mut(snapshot, name)?;
                live.source = saved.source.clone();
                *live.value = value.0.clone();
            }
            SecretChange::SetAllowedHosts { name, hosts } => {
                let allowed: Vec<_> = hosts.iter().map(|host| HostPattern::parse(host)).collect();
                if !target
                    .secrets
                    .iter()
                    .any(|entry| entry.env_var == *name && entry.allowed_hosts == allowed)
                {
                    return Err(invalid());
                }
                entry_mut(recorded, name)?.allowed_hosts = allowed.clone();
                entry_mut(snapshot, name)?.allowed_hosts = allowed;
            }
        }
    }
    // Keep caller order, including for overlapping placeholders.
    let mut installed = 0;
    for entry in &target.secrets {
        let Some(value) = batch.additions.get(&entry.env_var) else {
            continue;
        };
        if entry.source.is_none()
            || !entry.value.is_empty()
            || recorded.contains_env_var(&entry.env_var)
            || snapshot.contains_env_var(&entry.env_var)
            || snapshot
                .secrets
                .iter()
                .any(|old| old.placeholder == entry.placeholder)
        {
            return Err(invalid());
        }
        if environment
            .iter()
            .rfind(|var| var.key == entry.env_var)
            .is_some_and(|var| var.value != entry.placeholder)
        {
            return Err(ControlError::rejected(
                "invalid_request",
                "a command environment variable would hide the new secret placeholder",
            ));
        }
        recorded.secrets.push(entry.clone());
        let mut resolved = entry.clone();
        *resolved.value = value.0.clone();
        snapshot.secrets.push(resolved);
        defaults.env_remove.retain(|key| key != &entry.env_var);
        if !defaults.env_set.iter().any(|assignment| {
            assignment
                .split_once('=')
                .is_some_and(|(key, _)| key == entry.env_var)
        }) {
            defaults
                .env_set
                .push(format!("{}={}", entry.env_var, entry.placeholder));
        }
        installed += 1;
    }
    if installed != batch.additions.len() {
        return Err(invalid());
    }
    recorded.validate().map_err(|_| invalid())?;
    snapshot.validate().map_err(|_| invalid())?;
    Ok(())
}

fn referenced_entry<'a>(
    config: &'a SecretsConfig,
    name: &str,
) -> Result<&'a SecretEntry, ControlError> {
    config
        .secrets
        .iter()
        .find(|entry| entry.env_var == name && entry.source.is_some() && entry.value.is_empty())
        .ok_or_else(invalid)
}

fn entry_mut<'a>(
    config: &'a mut SecretsConfig,
    name: &str,
) -> Result<&'a mut SecretEntry, ControlError> {
    config
        .secrets
        .iter_mut()
        .find(|entry| entry.env_var == name)
        .ok_or_else(invalid)
}

fn invalid() -> ControlError {
    ControlError::rejected(
        "invalid_request",
        "secret bindings do not match the selected configuration",
    )
}

fn unavailable() -> ControlError {
    ControlError::rejected(
        "unsupported_feature",
        "live secret installation requires an active network and a compatible guest",
    )
}

fn unknown(message: &str) -> ControlError {
    ControlError {
        code: "configuration_outcome_unknown".into(),
        message: format!("{message}; restart to reconcile the saved configuration"),
        effect: ErrorEffect::Unknown,
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox_protocol::control::SecretValue;
    use microsandbox_types::modify::SecretSource;

    use super::*;

    fn entry(name: &str) -> SecretEntry {
        SecretEntry {
            env_var: name.into(),
            source: Some(SecretSource::Env { var: name.into() }),
            value: Default::default(),
            placeholder: format!("$MSB_{name}"),
            allowed_hosts: vec![HostPattern::Exact("api.example.com".into())],
            substitution: Default::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: true,
        }
    }

    #[test]
    fn mixed_install_keeps_values_out_of_catalog_and_guest_defaults() {
        let mut recorded = SecretsConfig {
            secrets: vec![entry("OLD"), entry("DROP")],
            ..Default::default()
        };
        let mut snapshot = recorded.clone();
        let mut target = SecretsConfig {
            secrets: vec![entry("OLD"), entry("NEW")],
            ..Default::default()
        };
        target.secrets[0].source = Some(SecretSource::Env {
            var: "ROTATED".into(),
        });
        target.secrets[0].allowed_hosts = vec![HostPattern::Exact("new.example.com".into())];
        target.secrets[1].placeholder = "custom-token".into();
        let batch = SecretInstallBatch {
            additions: [("NEW".into(), SecretValue("new-material".into()))].into(),
            changes: vec![
                SecretChange::Rotate {
                    name: "OLD".into(),
                    value: SecretValue("rotated-material".into()),
                },
                SecretChange::SetAllowedHosts {
                    name: "OLD".into(),
                    hosts: vec!["new.example.com".into()],
                },
                SecretChange::Remove {
                    name: "DROP".into(),
                },
            ],
        };
        let mut defaults = ExecDefaultsUpdateRequest::default();

        stage_entries(
            &batch,
            &target,
            &mut recorded,
            &mut snapshot,
            &mut defaults,
            &[],
            &PlaceholderOwners::default(),
        )
        .unwrap();

        assert_eq!(recorded.secrets.len(), 2);
        for (saved, desired) in recorded.secrets.iter().zip(&target.secrets) {
            assert!(saved.value.is_empty());
            assert_eq!(saved.env_var, desired.env_var);
            assert_eq!(saved.source, desired.source);
            assert_eq!(saved.allowed_hosts, desired.allowed_hosts);
        }
        assert_eq!(defaults.env_set, ["NEW=custom-token"]);
        assert_eq!(defaults.env_remove, ["DROP"]);
        assert_eq!(snapshot.secrets.len(), 2);
        assert_eq!(
            snapshot.secrets[0].allowed_hosts,
            target.secrets[0].allowed_hosts
        );
        assert!(snapshot.secrets[0].value.as_str() == "rotated-material");
        assert!(snapshot.secrets[1].value.as_str() == "new-material");
    }

    #[test]
    fn removal_alone_retracts_only_secret_owned_defaults() {
        let mut recorded = SecretsConfig {
            secrets: vec![entry("DROP"), entry("OVERRIDE")],
            ..Default::default()
        };
        let mut snapshot = recorded.clone();
        let batch = SecretInstallBatch {
            additions: Default::default(),
            changes: vec![
                SecretChange::Remove {
                    name: "DROP".into(),
                },
                SecretChange::Remove {
                    name: "OVERRIDE".into(),
                },
            ],
        };
        let mut defaults = ExecDefaultsUpdateRequest::default();

        stage_entries(
            &batch,
            &SecretsConfig::default(),
            &mut recorded,
            &mut snapshot,
            &mut defaults,
            &[EnvVar::new("OVERRIDE", "user-value")],
            &PlaceholderOwners::default(),
        )
        .unwrap();

        assert_eq!(defaults.env_remove, ["DROP"]);
        assert!(defaults.env_set.is_empty());
        assert!(recorded.secrets.is_empty());
        assert!(snapshot.secrets.is_empty());
    }

    #[test]
    fn removed_placeholders_stay_reserved_across_live_batches() {
        let mut recorded = SecretsConfig {
            secrets: vec![entry("OLD")],
            ..Default::default()
        };
        let mut snapshot = recorded.clone();
        let mut owners = PlaceholderOwners::default();
        owners.record(&snapshot);
        let mut target = SecretsConfig {
            secrets: vec![entry("NEW")],
            ..Default::default()
        };
        target.secrets[0].placeholder = entry("OLD").placeholder;
        let mut batch = SecretInstallBatch {
            additions: [("NEW".into(), SecretValue("host-only".into()))].into(),
            changes: vec![SecretChange::Remove { name: "OLD".into() }],
        };
        let mut defaults = ExecDefaultsUpdateRequest::default();

        let error = stage_entries(
            &batch,
            &target,
            &mut recorded,
            &mut snapshot,
            &mut defaults,
            &[],
            &owners,
        )
        .unwrap_err();
        assert_eq!(error.effect, ErrorEffect::None);
        assert!(recorded.contains_env_var("OLD"));
        assert!(snapshot.contains_env_var("OLD"));
        assert!(defaults.env_set.is_empty());
        assert!(defaults.env_remove.is_empty());

        // A separate removal also leaves the old placeholder in running processes.
        snapshot.secrets.clear();
        recorded.secrets.clear();
        batch.changes.clear();
        assert!(
            stage_entries(
                &batch,
                &target,
                &mut recorded,
                &mut snapshot,
                &mut defaults,
                &[],
                &owners
            )
            .is_err()
        );
        stage_entries(
            &batch,
            &target,
            &mut recorded,
            &mut snapshot,
            &mut defaults,
            &[],
            &PlaceholderOwners::default(),
        )
        .unwrap();
        assert!(snapshot.contains_env_var("NEW"));
    }

    #[test]
    fn install_rejects_shadowed_placeholders_before_publication() {
        let batch = SecretInstallBatch {
            additions: [("NEW".into(), SecretValue("host-only".into()))].into(),
            ..Default::default()
        };
        let target = SecretsConfig {
            secrets: vec![entry("NEW")],
            ..Default::default()
        };
        let mut recorded = SecretsConfig::default();
        let mut snapshot = recorded.clone();
        let mut defaults = ExecDefaultsUpdateRequest::default();

        let error = stage_entries(
            &batch,
            &target,
            &mut recorded,
            &mut snapshot,
            &mut defaults,
            &[EnvVar::new("NEW", "override")],
            &PlaceholderOwners::default(),
        )
        .unwrap_err();

        assert_eq!(error.effect, ErrorEffect::None);
        assert!(recorded.secrets.is_empty());
        assert!(snapshot.secrets.is_empty());
        assert!(defaults.env_set.is_empty());
    }

    #[test]
    fn install_rejects_inline_material_missing_references_and_duplicate_placeholders() {
        let batch = SecretInstallBatch {
            additions: [("NEW".into(), SecretValue("host-only".into()))].into(),
            ..Default::default()
        };
        let mut inline = entry("NEW");
        inline.value.push_str("inline");
        let mut missing = entry("NEW");
        missing.source = None;
        let mut duplicate = entry("NEW");
        duplicate.placeholder = entry("OLD").placeholder;

        for invalid in [inline, missing, duplicate, entry("WRONG")] {
            let target = SecretsConfig {
                secrets: vec![invalid],
                ..Default::default()
            };
            let mut recorded = SecretsConfig {
                secrets: vec![entry("OLD")],
                ..Default::default()
            };
            let mut snapshot = recorded.clone();
            let mut defaults = ExecDefaultsUpdateRequest::default();
            let error = stage_entries(
                &batch,
                &target,
                &mut recorded,
                &mut snapshot,
                &mut defaults,
                &[],
                &PlaceholderOwners::default(),
            )
            .unwrap_err();

            assert_eq!(error.effect, ErrorEffect::None);
            assert!(defaults.env_set.is_empty());
        }
    }
}
